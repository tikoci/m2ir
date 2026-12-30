// cspell:ignore seg noromon nowinbox nossh
/**
 * W3: how a link through an agent fails (#24 question 3). One part per run:
 *
 *   bun w3.ts refuse    a connect that cannot work, one cause at a time
 *   bun w3.ts lost      an open link whose path breaks
 *   bun w3.ts odd       link ids with another low byte; raw 0xff0018
 *
 * Every case changes one thing, measures, and undoes it; a normal connect
 * after each undo is the control. A second agent session with a link of its
 * own shows who gets which logout. Writes only to this track's own CHRs.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type EncEntry,
	encBytes,
	encStr,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { CMD_GET } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { losslessMessage } from "../../../2026-11-winbox-attributes/harness/capture.ts";
import type { PumpOutcome } from "../../../2026-11-winbox-attributes/harness/pump.ts";
import {
	evidenceName,
	removeRows,
	requireNoRows,
	withCleanup,
} from "../../harness/cleanup.ts";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { explain, Router } from "../../harness/lab-setup.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import {
	AgentSession,
	CMD_LOGOUT,
	connectFields,
	linkPath,
	type TranscriptRecord,
} from "../../harness/relay.ts";

type Json = Record<string, unknown>;
const PART = process.argv[2] ?? "";
const LIST = "m2ir-w3";
const [IDENTITY, RESOURCE] = [[24, 1], [24, 2]];
const ADDRESS_LIST = [20, 35];
const [ADDOBJ, NAME] = [0xfe0005, 0xfe0010];
const STREAM = 3;

const machine = (name: string) => {
	const m = requireOwned(name, recordedMachines(), liveMachines());
	return {
		name,
		rest: new Router(name),
		pcap: m.captures?.["ether2"] ?? "",
		nic: (m.networks[1]?.mac ?? "").toLowerCase(),
		winbox: (m as unknown as { ports: { winbox: { host: number } } }).ports
			.winbox.host,
	};
};
const agent = machine(AGENT);
const target = machine(TARGET);
type Machine = typeof agent;
const save = (name: string, value: unknown) =>
	writeFileSync(
		join(import.meta.dir, name),
		`${JSON.stringify(value, null, "\t")}\n`,
	);

// ── writes ──────────────────────────────────────────────────────────────
let writes = 0;
async function post(m: Machine, path: string, body: Json): Promise<void> {
	requireOwned(m.name, recordedMachines(), liveMachines());
	await m.rest.rest("POST", path, body);
	writes++;
}
type Change = { do: () => Promise<void>; undo: () => Promise<void> };
const setting = (m: Machine, path: string, on: Json, off: Json): Change => ({
	do: () => post(m, path, on),
	undo: () => post(m, path, off),
});
const romonOff = (m: Machine) =>
	setting(m, "/tool/romon/set", { enabled: "no" }, { enabled: "yes" });
const secretOn = (m: Machine) =>
	setting(
		m,
		"/tool/romon/set",
		{ secrets: labSecret("romon-s1") },
		{ secrets: "" },
	);
const linkDown = setting(
	target,
	"/interface/set",
	{ ".id": "ether2", disabled: "yes" },
	{ ".id": "ether2", disabled: "no" },
);
const winboxOff = setting(
	target,
	"/ip/service/set",
	{ numbers: "winbox", disabled: "yes" },
	{ numbers: "winbox", disabled: "no" },
);
/** Undone in the end whatever happens, the last change first. */
const undo: Array<() => Promise<void>> = [];
async function change(c: Change): Promise<void> {
	undo.push(c.undo);
	await c.do();
}
async function restore(): Promise<void> {
	while (undo.length > 0) {
		await undo.at(-1)?.();
		undo.pop();
	}
}
async function snapshot(m: Machine): Promise<Json> {
	const get = (path: string) => m.rest.rest("GET", path) as Promise<Json[]>;
	const { secrets, ...romon } = (await m.rest.rest(
		"GET",
		"/tool/romon",
	)) as Json;
	if (typeof secrets !== "string") throw new Error("w3: no secret list");
	const pick = (rows: Json[], ...keys: string[]) =>
		rows.map((r) => Object.fromEntries(keys.map((k) => [k, r[k]])));
	return {
		romon: { ...romon, "secrets set": secrets !== "" },
		interfaces: pick(await get("/interface"), "name", "disabled"),
		winbox: pick(
			(await get("/ip/service")).filter(
				(s) => s["name"] === "winbox" && s["dynamic"] !== "true",
			),
			"name",
			"disabled",
			"address",
		),
	};
}

// ── sessions ────────────────────────────────────────────────────────────
const secrets = Object.values(readSecrets());
const T0 = Date.now();
type Timed = TranscriptRecord & { at: number };
const records: Timed[] = [];
const sessions: AgentSession[] = [];
async function open(
	label: string,
	m: Machine,
	user: string,
	idleTimeoutMs?: number,
) {
	const s = await AgentSession.open(
		{ host: "127.0.0.1", port: m.winbox, user, pass: labSecret(user) },
		{
			label,
			secrets,
			onRecord: (r) => records.push({ ...r, at: Date.now() - T0 }),
			...(idleTimeoutMs === undefined ? {} : { idleTimeoutMs }),
		},
	);
	sessions.push(s);
	return s;
}
/** The target's RoMON id. Not always ether2's MAC, and it can change. */
let targetId = "";
async function readTargetId(): Promise<void> {
	const romon = (await target.rest.rest("GET", "/tool/romon")) as Json;
	targetId = String(romon["current-id"] ?? "");
}
const connect = (
	s: AgentSession,
	note: string,
	user = "lab-target",
	timeoutMs = 12_000,
) =>
	s.connect(
		connectFields({ romonId: targetId, user, pass: labSecret(user) }),
		{ note, timeoutMs },
	);
const hexErr = (n: number | null) => (n === null ? null : `0x${n.toString(16)}`);
type Connected = Awaited<ReturnType<typeof connect>>;
const briefConnect = (c: Connected): Json =>
	c.status === "refused"
		? { status: c.status, errno: hexErr(c.errno), errstr: c.errstr, ms: c.ms }
		: { status: c.status, ms: c.ms };
const brief = (o: PumpOutcome): Json =>
	o.status === "timeout"
		? { status: o.status, ms: o.waitedMs }
		: {
				status: o.status,
				ms: Math.round(o.rx.tMs - o.tx.tMs),
				errno: hexErr(o.errno),
				errstr: o.errstr,
				"has request id": o.rx.reqId !== null,
			};
/**
 * A refusal has no request id, so it goes to the oldest request waiting on its
 * path. A read made while another may still wait therefore takes a path of its
 * own.
 */
const read = (
	s: AgentSession,
	link: number,
	note: string,
	timeoutMs = 3000,
	path = IDENTITY,
) => s.request(linkPath(link, path), CMD_GET, [], { note, timeoutMs });
async function mustOpen(s: AgentSession, note: string): Promise<number> {
	// After an undo the target may need a moment to be found again.
	for (let i = 0; i < 8; i++) {
		await readTargetId();
		const c = await connect(s, note);
		if (c.status === "open") return c.link;
		await Bun.sleep(1000);
	}
	throw new Error(`w3: no link for ${note}`);
}

// ── what a case saw ─────────────────────────────────────────────────────
const checkpoint = () => ({
	at: Date.now(),
	record: records.length,
	pcap: pcapEnd(readFileSync(agent.pcap)),
});
type Checkpoint = ReturnType<typeof checkpoint>;
const entry = (r: TranscriptRecord, key: string) =>
	r.decode.ok
		? (r.decode.entries as Array<{ key: string; value: unknown }>).find(
				(e) => e.key === key,
			)?.value
		: undefined;
/** Messages without a request of ours, by the session that got them. */
const pushesSince = (c: Checkpoint) =>
	records
		.slice(c.record)
		.filter((r) => r.direction === "rx" && entry(r, "0xff0006") === undefined)
		.map((r) => ({
			session: r.session,
			ms: T0 + r.at - c.at,
			from: r.path,
			cmd: hexErr((entry(r, "0xff0007") as number | undefined) ?? null),
			errno: hexErr((entry(r, "0xff0008") as number | undefined) ?? null),
		}));
/**
 * Stream frames on the agent's end of the link: who sent what, and when. The
 * capture's clock is not the host's (about 0.5 s behind it in one lab), so the
 * times count from the first frame here and do not compare with `pushes`.
 */
function streamSince(c: Checkpoint): string[] {
	const frames = framesFrom(readFileSync(agent.pcap), c.pcap).filter(
		(f) => isRomon(f.bytes) && f.bytes[14] === STREAM,
	);
	const t0 = frames[0]?.t ?? 0;
	return frames.map((f) => {
			const r = toFrameRecord(f, {
				nic: agent.nic,
				capturePoint: `${AGENT}/ether2`,
				t0,
			});
			const get = (name: string) => field(r.decode, name);
			const bytes = String(get("data.payload") ?? "").length / 2;
			return `${Math.round((f.t - t0) * 1000)} ${r.direction} port ${get("data.source-port")}>${get("data.destination-port")} seg ${get("stream.type")} ${bytes}B`;
	});
}
const cases: Json[] = [];
function report(name: string, c: Checkpoint, seen: Json): void {
	const stream = streamSince(c);
	const row = {
		case: name,
		...seen,
		pushes: pushesSince(c),
		"stream frames": stream.length,
		stream: stream.slice(0, 60),
	};
	cases.push(row);
	const { stream: _s, ...short } = row;
	console.log(JSON.stringify(short));
}
const logoutOf = (c: Checkpoint, session: string, link: number) =>
	records
		.slice(c.record)
		.find(
			(r) =>
				r.session === session &&
				entry(r, "0xff0007") === CMD_LOGOUT &&
				r.path?.[1] !== undefined &&
				(r.path[1] === link || r.path[1] === (link & ~0xff)),
		);
async function waitFor(check: () => unknown, maxMs: number): Promise<void> {
	const t0 = Date.now();
	while (!check() && Date.now() - t0 < maxMs) await Bun.sleep(50);
}

// ── parts ───────────────────────────────────────────────────────────────
async function refuse(): Promise<void> {
	const a = await open("a", agent, "lab-agent");
	const b = await open("b", agent, "lab-agent");
	const noRomon = await open("no-romon", agent, "lab-agent-noromon");
	const CASES: Array<[string, Change | null, AgentSession, string]> = [
		["control", null, a, "lab-target"],
		["agent user without romon", null, noRomon, "lab-target"],
		["target user without winbox", null, a, "lab-target-nowinbox"],
		["target user without ssh", null, a, "lab-target-nossh"],
		["target winbox service off", winboxOff, a, "lab-target"],
		["target RoMON off", romonOff(target), a, "lab-target"],
		["agent RoMON off", romonOff(agent), a, "lab-target"],
		["secret on the target only", secretOn(target), a, "lab-target"],
		["secret on the agent only", secretOn(agent), a, "lab-target"],
		["target link down", linkDown, a, "lab-target"],
	];
	for (const [name, what, s, user] of CASES) {
		// A link of another session, opened before the change.
		const witness = await mustOpen(b, `witness for ${name}`);
		if (what) await change(what);
		const c = checkpoint();
		const first = await connect(s, name, user);
		const used =
			first.status === "open" ? brief(await read(s, first.link, name)) : null;
		const old = await read(b, witness, `witness read, ${name}`);
		// The control for "winbox service off": it must stop a direct login.
		// Its socket closes itself after 4 s of silence, so none is left behind.
		const directly = await open("direct", target, "lab-target", 4000).then(
			() => "open",
			(e: Error) => `failed: ${e.message}`,
		);
		await Bun.sleep(300);
		report(name, c, {
			connect: briefConnect(first),
			read: used,
			"link opened before": brief(old),
			"direct login": directly,
		});
		await restore();
	}
}

async function lost(): Promise<void> {
	const a = await open("a", agent, "lab-agent");
	const b = await open("b", agent, "lab-agent");
	const CASES: Array<[string, Change, number | null, boolean]> = [
		// name, change, undo after ms (null: after the logout), send a request
		["link down, request sent", linkDown, null, true],
		["link down, idle", linkDown, null, false],
		["link down for 2 s, request sent", linkDown, 2000, true],
		["target RoMON off, request sent", romonOff(target), null, true],
		["agent RoMON off, request sent", romonOff(agent), null, true],
		["secret on the target only, request sent", secretOn(target), null, true],
		["target winbox service off, request sent", winboxOff, null, true],
	];
	for (const [name, what, undoAfter, send] of CASES) {
		const [link, other] = [
			await mustOpen(a, `link for ${name}`),
			await mustOpen(b, `second session's link for ${name}`),
		];
		const before = brief(await read(a, link, `before, ${name}`));
		await change(what);
		const c = checkpoint();
		const pending = send
			? read(a, link, `during, ${name}`, 15_000)
			: new Promise<null>(() => {});
		if (undoAfter !== null) {
			await Bun.sleep(undoAfter);
			await restore();
		}
		const reply = await Promise.race([
			pending,
			// Once the link is gone no answer can come.
			waitFor(() => logoutOf(c, "a", link), 20_000).then(() => null),
		]);
		await Bun.sleep(500);
		const gone = logoutOf(c, "a", link);
		const after = brief(
			await read(a, link, `after, ${name}`, 3000, RESOURCE),
		);
		await restore();
		// Does the link itself come back, and when does its id stop to exist?
		await Bun.sleep(1000);
		const undone = brief(
			await read(a, link, `after the undo, ${name}`, 3000, RESOURCE),
		);
		// Is the link of the other session, not used meanwhile, still good?
		const theirs = brief(await read(b, other, `other link, ${name}`, 8000));
		report(name, c, {
			before,
			"request during": reply ? brief(reply) : send ? "no answer" : "none sent",
			"logout ms": gone ? T0 + gone.at - c.at : null,
			"request after": after,
			"request after the undo": undone,
			"other session's link after the undo": theirs,
		});
	}
}

async function odd(): Promise<void> {
	const a = await open("a", agent, "lab-agent");
	const direct = await open("direct", target, "lab-target");
	const [l1, l2] = [await mustOpen(a, "first"), await mustOpen(a, "second")];
	for (const [name, link] of [["first", l1], ["second", l2]] as const) {
		const c = checkpoint();
		const low = await Promise.all(
			[0x06, 0x00, 0x01, 0x05, 0x07, 0xff].map(async (x) => [
				`0x${x.toString(16).padStart(2, "0")}`,
				brief(await read(a, ((link & ~0xff) | x) >>> 0, `low byte ${x}`)),
			]),
		);
		const still = brief(await read(a, link, "still open"));
		report(`low byte of the ${name} link`, c, {
			"opened with": link & 0xff,
			answers: Object.fromEntries(low),
			"the link itself afterwards": still,
		});
	}
	const forged: EncEntry[] = [
		encBytes(0xff0018, Buffer.from("020202020202", "hex")),
	];
	const content = (o: PumpOutcome) =>
		o.status === "timeout"
			? null
			: JSON.stringify(
					losslessMessage(o.reply).filter(
						(e) => !["0xff0006", "0xff001c", "0xff0001"].includes(e.key),
					),
				);
	for (const [name, s, prefix, host] of [
		["relayed", a, [2, l1], 1],
		["direct", direct, [], 3],
	] as const) {
		const c = checkpoint();
		const get = (extra: EncEntry[]) =>
			s.request([...prefix, ...IDENTITY], CMD_GET, extra, { note: name });
		const [plain, withKey] = [await get([]), await get(forged)];
		const known = new Set(
			((await target.rest.rest("GET", "/log")) as Json[]).map((r) => r[".id"]),
		);
		const add = (host: number, extra: EncEntry[]) => {
			// 198.51.100.x, least significant byte first, as in w2.ts.
			const v = (198 | (51 << 8) | (100 << 16) | (host << 24)) >>> 0;
			return s.request(
				[...prefix, ...ADDRESS_LIST],
				ADDOBJ,
				[
					{ fullKey: 3, tcode: 0x08, value: v },
					{ fullKey: 4, tcode: 0x08, value: v },
					encStr(NAME, LIST),
					...extra,
				],
				{ note: `add ${name}` },
			);
		};
		// The plain add is the control for the log line.
		const adds = [
			await add(host, []),
			await add(host + 1, forged),
		];
		writes += adds.filter((o) => o.status === "ok").length;
		await Bun.sleep(300);
		const log = ((await target.rest.rest("GET", "/log")) as Json[])
			.filter((r) => !known.has(r[".id"]))
			.map((r) => `${r["topics"]}: ${r["message"]}`);
		report(`raw 0xff0018, ${name}`, c, {
			"reply with the key": brief(withKey),
			"same content": content(plain) === content(withKey),
			adds: adds.map(brief),
			log,
		});
	}
}

const PARTS: Record<string, () => Promise<void>> = { refuse, lost, odd };
const part = PARTS[PART];
if (!part) throw new Error("usage: w3.ts refuse|lost|odd");
const explained = [
	"/tool/romon/set enabled=no",
	"/tool/romon/set secrets=PLACEHOLDER",
	"/interface/set numbers=ether2 disabled=yes",
	"/ip/service/set numbers=winbox disabled=yes",
].map(explain);
save(`explain-${PART}.json`, explained);
if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
	throw new Error(`centrs rejected a command; see explain-${PART}.json`);
await requireNoRows(target.rest, LIST);
const before = { agent: await snapshot(agent), target: await snapshot(target) };

let after: Json = {};
let restored = false;
await withCleanup(part, [
	restore,
	async () => {
		writes += await removeRows(target.rest, LIST);
	},
	() => Promise.all(sessions.map((s) => s.close())),
	// Before any evidence is named: a router left changed is a failure too.
	async () => {
		const states = await Promise.allSettled([snapshot(agent), snapshot(target)]);
		after = Object.fromEntries(
			states.map((x, i) => [
				["agent", "target"][i] ?? "",
				x.status === "fulfilled" ? x.value : { unread: String(x.reason) },
			]),
		);
		restored = JSON.stringify(before) === JSON.stringify(after);
		if (!restored) throw new Error("w3: not restored");
	},
	(failure) =>
		writeFileSync(
			join(import.meta.dir, evidenceName(`step-w3-${PART}.jsonl`, failure)),
			records.map((r) => `${JSON.stringify(r)}\n`).join(""),
		),
	(failure) =>
		save(evidenceName(`control-${PART}.json`, failure), {
			cases,
			before,
			after,
			restored,
			writes,
			...(failure ? { failure: String(failure) } : {}),
		}),
]);
console.log(`${writes}w, restored`);
