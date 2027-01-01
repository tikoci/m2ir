// cspell:ignore pcaps nics
/**
 * What the relay legs share from W4 on: the two routers, writes that are
 * undone, WinBox sessions with a redacted transcript, and what the link
 * carried since a checkpoint. w3.ts has its own copy of most of this, kept as
 * the script its evidence came from.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CMD_GET } from "../../2026-10-chr-extraction/ws3c/probe.ts";
import type { PumpOutcome } from "../../2026-11-winbox-attributes/harness/pump.ts";
import { evidenceName, UndoStack, withCleanup } from "./cleanup.ts";
import { toFrameRecord } from "./decode-pcap.ts";
import { AGENT, TARGET } from "./lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "./lab-machines.ts";
import { labSecret, readSecrets } from "./lab-secrets.ts";
import { explain, Router } from "./lab-setup.ts";
import { field, isRomon } from "./overlay.ts";
import { framesFrom, pcapEnd } from "./pcap.ts";
import {
	AgentSession,
	CMD_LOGOUT,
	connectFields,
	linkPath,
	type TranscriptRecord,
} from "./relay.ts";

export type Json = Record<string, unknown>;
export type Row = Record<string, string>;
const STREAM = 3;
const IDENTITY = [24, 1];
const T0 = Date.now();
export const now = () => Date.now() - T0;

// ── routers and writes ──────────────────────────────────────────────────
export function machine(name: string) {
	const m = requireOwned(name, recordedMachines(), liveMachines());
	const router = new Router(name);
	const { ports } = m as unknown as {
		ports: Record<"winbox" | "http", { host: number }>;
	};
	return {
		name,
		rest: router,
		rows: (path: string) => router.rest("GET", path) as Promise<Row[]>,
		pcap: m.captures?.["ether2"] ?? "",
		/** Every captured end, by interface name. */
		pcaps: m.captures ?? {},
		/** MACs by interface name. */
		nics: Object.fromEntries(
			m.networks.map((n, i) => [`ether${i + 1}`, n.mac.toLowerCase()]),
		) as Record<string, string>,
		nic: (m.networks[1]?.mac ?? "").toLowerCase(),
		winbox: ports.winbox.host,
		/** REST as another user than the managed one. */
		restAs: async (user: string, method: string, path: string) => {
			const r = await fetch(`http://127.0.0.1:${ports.http.host}/rest${path}`, {
				method,
				headers: {
					authorization: `Basic ${btoa(`${user}:${labSecret(user)}`)}`,
				},
				signal: AbortSignal.timeout(10_000),
			});
			return { status: r.status, body: (await r.text()).slice(0, 200) };
		},
	};
}
export type Machine = ReturnType<typeof machine>;
export const agent = machine(AGENT);
export const target = machine(TARGET);

export const spent = { writes: 0 };
/** One write to a router of ours: a command with a body, or a removal. */
export async function write(
	m: Machine,
	method: "POST" | "DELETE",
	path: string,
	body?: Json,
): Promise<void> {
	requireOwned(m.name, recordedMachines(), liveMachines());
	await m.rest.rest(method, path, body);
	spent.writes++;
}
const undo = new UndoStack();
/** Run `step` in restore(), whatever happens in between. */
export const onRestore = (step: () => Promise<unknown>) => undo.push(step);
/** A router can miss one request, so a failed step is tried again. */
export const restore = () => undo.runAgain(4, 2000);
/** Set `on` now and `off`, what the router had before, in restore(). */
export async function change(
	m: Machine,
	path: string,
	on: Json,
	off: Json,
): Promise<void> {
	undo.push(() => write(m, "POST", path, off));
	await write(m, "POST", path, on);
}
/** Add a row now and remove it in restore(). */
export async function add(m: Machine, path: string, body: Json): Promise<void> {
	requireOwned(m.name, recordedMachines(), liveMachines());
	const known = new Set((await m.rows(path)).map((r) => r[".id"]));
	undo.push(async () => {
		// By name, so a row whose reply was lost is found too.
		for (const r of await m.rows(path))
			if (r["name"] === body["name"] && !known.has(r[".id"]))
				await write(m, "DELETE", `${path}/${r[".id"]}`);
	});
	await m.rest.rest("PUT", path, body);
	spent.writes++;
}
// ── sessions ────────────────────────────────────────────────────────────
export type Timed = TranscriptRecord & { at: number };
export const records: Timed[] = [];
export const sessions: AgentSession[] = [];
export async function open(
	label: string,
	m: Machine,
	user: string,
	loginTimeoutMs = 10_000,
): Promise<AgentSession> {
	// The name may carry login options, `name+c`; the password is the user's.
	const pass = labSecret(user.split("+")[0] ?? user);
	const s = await AgentSession.open(
		{ host: "127.0.0.1", port: m.winbox, user, pass },
		{
			label,
			secrets: Object.values(readSecrets()),
			onRecord: (r) => records.push({ ...r, at: now() }),
			loginTimeoutMs,
		},
	);
	sessions.push(s);
	return s;
}
/** Does a direct WinBox login work? Its session is closed again. */
export async function tryLogin(m: Machine, user: string): Promise<string> {
	const t0 = Date.now();
	try {
		const s = await open(`direct ${m.name}`, m, user, 4000);
		sessions.splice(sessions.indexOf(s), 1);
		await s.close();
		return "open";
	} catch (e) {
		return `failed after ${Date.now() - t0} ms: ${(e as Error).message}`;
	}
}
/** Read before each connect: it is not always ether2's MAC. */
export async function connect(
	s: AgentSession,
	note: string,
	user = "lab-target",
) {
	const romon = (await target.rest.rest("GET", "/tool/romon")) as Row;
	return s.connect(
		connectFields({
			romonId: romon["current-id"] ?? "",
			user,
			pass: labSecret(user),
		}),
		{ note },
	);
}
/**
 * The link of a connect that was answered before its login was done, once it
 * works. Its id ends in 05 then; the link answers under 06.
 */
export async function settled(
	s: AgentSession,
	link: number,
): Promise<number | null> {
	const id = ((link & ~0xff) | 0x06) >>> 0;
	for (let i = 0; i < 10; i++) {
		const o = await s.request(linkPath(id, IDENTITY), CMD_GET, [], {
			note: "early reply, settling",
			timeoutMs: 1000,
		});
		if (o.status === "ok") return id;
	}
	return null;
}
export async function mustOpen(
	s: AgentSession,
	note: string,
	user?: string,
): Promise<number> {
	for (let i = 0; i < 8; i++) {
		const c = await connect(s, note, user);
		if (c.status === "open") {
			// Trying again would leave a link behind that nobody counts.
			const link = c.loggedIn ? c.link : await settled(s, c.link);
			if (link === null)
				throw new Error(`leg: an early reply that never worked for ${note}`);
			return link;
		}
		await Bun.sleep(1000);
	}
	throw new Error(`leg: no link for ${note}`);
}
export const read = (
	s: AgentSession,
	link: number,
	note: string,
	path = IDENTITY,
) => s.request(linkPath(link, path), CMD_GET, [], { note, timeoutMs: 3000 });

const hex = (n: unknown) =>
	typeof n === "number" ? `0x${n.toString(16)}` : null;
export const briefConnect = (c: Awaited<ReturnType<typeof connect>>): Json =>
	c.status === "refused"
		? { status: c.status, errno: hex(c.errno), errstr: c.errstr, ms: c.ms }
		: c.status === "open"
			? { status: c.status, loggedIn: c.loggedIn, ms: c.ms }
			: { status: c.status, ms: c.ms };
export const brief = (o: PumpOutcome): Json =>
	o.status === "timeout"
		? { status: o.status, ms: o.waitedMs }
		: {
				status: o.status,
				ms: Math.round(o.rx.tMs - o.tx.tMs),
				errno: hex(o.errno),
				errstr: o.errstr,
			};

// ── what happened since a checkpoint ────────────────────────────────────
export const checkpoint = () => {
	// Reading the capture takes several ms, so the time comes after it.
	const pcap = pcapEnd(readFileSync(agent.pcap));
	return { at: now(), record: records.length, pcap };
};
export type Checkpoint = ReturnType<typeof checkpoint>;
export const entry = (r: TranscriptRecord, key: string) =>
	r.decode.ok
		? (r.decode.entries as Array<{ key: string; value: unknown }>).find(
				(e) => e.key === key,
			)?.value
		: undefined;
/** Messages without a request of ours, by the session that got them. */
export const pushesSince = (c: Checkpoint) =>
	records
		.slice(c.record)
		.filter((r) => r.direction === "rx" && entry(r, "0xff0006") === undefined)
		.map((r) => ({
			session: r.session,
			ms: r.at - c.at,
			from: r.path,
			cmd: hex(entry(r, "0xff0007")),
			errno: hex(entry(r, "0xff0008")),
		}));
/** When `session` heard that `link` ended, in ms since the checkpoint. */
export function logoutMs(
	c: Checkpoint,
	session: string,
	link: number,
): number | null {
	const r = records
		.slice(c.record)
		.find(
			(r) =>
				r.session === session &&
				r.direction === "rx" &&
				entry(r, "0xff0007") === CMD_LOGOUT &&
				(r.path?.[1] === link || r.path?.[1] === (link & ~0xff) >>> 0),
		);
	return r ? r.at - c.at : null;
}
export interface Segment {
	/** Seconds on the capture's clock; compare only with other segments. */
	t: number;
	from: "agent" | "target";
	/** The agent's port, which names the link's stream. */
	port: number;
	type: number;
	bytes: number;
}
/** Stream segments on the agent's end of the link. */
export function segmentsSince(c: Checkpoint): Segment[] {
	return framesFrom(readFileSync(agent.pcap), c.pcap)
		.filter((f) => isRomon(f.bytes) && f.bytes[14] === STREAM)
		.map((f) => {
			const r = toFrameRecord(f, {
				nic: agent.nic,
				capturePoint: `${AGENT}/ether2`,
				t0: 0,
			});
			const get = (name: string) => field(r.decode, name);
			const [src, dst] = [
				Number(get("data.source-port")),
				Number(get("data.destination-port")),
			];
			const fromAgent = dst === 4;
			return {
				t: f.t,
				from: fromAgent ? "agent" : "target",
				port: fromAgent ? src : dst,
				type: Number(get("stream.type")),
				bytes: String(get("data.payload") ?? "").length / 2,
			} as Segment;
		});
}
export async function waitFor(
	check: () => unknown | Promise<unknown>,
	maxMs: number,
	everyMs = 50,
): Promise<boolean> {
	const t0 = Date.now();
	while (Date.now() - t0 < maxMs) {
		if (await check()) return true;
		await Bun.sleep(everyMs);
	}
	return false;
}

// ── running a part ──────────────────────────────────────────────────────
export interface Part {
	dir: string;
	/** Names the evidence: control-<name>.json and step-<leg>-<name>.jsonl. */
	leg: string;
	name: string;
	/** Where the transcript goes when it is not for the repo as it is. */
	transcripts?: string;
	/** Commands the part writes, checked with centrs first. */
	commands: string[];
	/** Read before and after; the two must be equal. */
	snapshot: () => Promise<Json>;
	/**
	 * For a part that puts defaults back and not what it found: true when the
	 * routers have them. Otherwise nothing is written.
	 */
	ready?: (before: Json) => boolean;
	body: (report: (row: Json) => void) => Promise<void>;
}
export async function runPart(p: Part): Promise<void> {
	const save = (name: string, value: unknown) =>
		writeFileSync(join(p.dir, name), `${JSON.stringify(value, null, "\t")}\n`);
	const explained = p.commands.map(explain);
	if (explained.length > 0) save(`explain-${p.name}.json`, explained);
	if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
		throw new Error(`centrs rejected a command; see explain-${p.name}.json`);
	const before = await p.snapshot();
	if (p.ready && !p.ready(before))
		throw new Error(
			`${p.leg}: not the lab's baseline, nothing was changed: ${JSON.stringify(before)}`,
		);
	const cases: Json[] = [];
	let after: Json = {};
	await withCleanup(
		() =>
			p.body((row) => {
				cases.push(row);
				console.log(JSON.stringify(row));
			}),
		[
			restore,
			() => Promise.all(sessions.map((s) => s.close())),
			async () => {
				after = await p.snapshot();
				if (JSON.stringify(before) !== JSON.stringify(after))
					throw new Error(`${p.leg}: not restored`);
			},
			(failure) =>
				writeFileSync(
					join(
						p.transcripts ?? p.dir,
						evidenceName(`step-${p.leg}-${p.name}.jsonl`, failure),
					),
					records.map((r) => `${JSON.stringify(r)}\n`).join(""),
				),
			(failure) =>
				save(evidenceName(`control-${p.name}.json`, failure), {
					cases,
					before,
					after,
					writes: spent.writes,
					...(failure ? { failure: String(failure) } : {}),
				}),
		],
	);
	console.log(`${spent.writes}w, restored`);
}
