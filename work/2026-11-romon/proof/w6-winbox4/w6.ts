// cspell:ignore noromon
/**
 * W6: WinBox 4 against a RoMON agent, through the decrypting proxy.
 *
 *   bun w6.ts users <file>     add a user per case on the target, log the writes
 *   bun w6.ts files <file>     write the saved list WinBox opens
 *   bun w6.ts evidence <dir>   the GUI cases for the repo, from the transcripts
 *   bun w6.ts windows <dir>    the two windows of case K, the same way
 *   bun w6.ts sample <file>    log changes of /user/active on both routers
 *   bun w6.ts summary <dir>    one line per event of <dir>/capture.jsonl
 *   bun w6.ts cdb <file>       the records of a saved list, without passwords
 *
 * The list holds lab passwords, so it is written for this user only and
 * never into the repo.
 *
 * Each case has a target user of its own, `case-a` and so on: WinBox keeps one
 * row for an address and user. The first list had `lab-target` in all of them,
 * and only the last one, H, was left.
 */
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
	decodeM2,
	type EncEntry,
	encBool,
	encodeM2,
	encStr,
	encU32,
	findEntry,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { explain } from "../../harness/lab-setup.ts";
import { type Json, machine } from "../../harness/leg.ts";
import { CMD_ROMON_CONNECT, REDACTED } from "../../harness/redact.ts";

const MAGIC = [0x0d, 0xf0, 0x1d, 0xc0];
const KEY = {
	keep: 0x07,
	id: 0xfe0001,
	host: 0x01,
	login: 0x02,
	password: 0x03,
	note: 0x04,
	descr: 0xfe0009,
	group: 0x08,
	profile: 0x0c,
	agent: 0x0b,
} as const;

interface SavedRow {
	id: number;
	host: string;
	login: string;
	/** null: not saved. */
	password: string | null;
	note: string;
	agent: string;
}
/** The first port of the proxy; case A, H and I use it, the others count on. */
const PORT = 18291;
const CASES = ["a", "b", "c", "d", "e", "f", "g"];
const at = (n: number, host = "127.0.0.1") => `${host}:${PORT + n}`;

function encodeRow(r: SavedRow): Uint8Array {
	const entries: EncEntry[] = [
		encBool(KEY.keep, r.password !== null),
		encU32(KEY.id, r.id),
		encStr(KEY.host, r.host),
		encStr(KEY.login, r.login),
		encStr(KEY.password, r.password ?? ""),
		encStr(KEY.note, r.note),
		encStr(KEY.descr, r.note),
		encStr(KEY.group, "w6"),
		encStr(KEY.profile, "<own>"),
		encStr(KEY.agent, r.agent),
	];
	const body = encodeM2(entries);
	const out = new Uint8Array(4 + body.length);
	new DataView(out.buffer).setUint32(0, body.length, true);
	out.set(body, 4);
	return out;
}

function rows(targetId: string): SavedRow[] {
	const secrets = readSecrets();
	const secret = (name: string) => {
		const v = secrets[name];
		if (v === undefined) throw new Error(`w6: no lab password for ${name}`);
		return v;
	};
	let id = 0;
	const agent = (
		c: string,
		host: string,
		login = "lab-agent",
		more: Partial<SavedRow> = {},
	): SavedRow => ({
		id: ++id,
		host,
		login,
		password: secret(login),
		note: `agent of ${c}, leave`,
		agent: "",
		...more,
	});
	const target = (
		c: string,
		via: string,
		more: Partial<SavedRow> = {},
	): SavedRow => ({
		id: ++id,
		host: targetId,
		login: `case-${c.toLowerCase()}`,
		password: secret(`case-${c.toLowerCase()}`),
		note: `CASE ${c}`,
		agent: via,
		...more,
	});
	const merge = (
		c: "X" | "Y",
		note: string,
		via: string,
		rowId: number,
		spell = (host: string) => host,
	): SavedRow => ({
		id: rowId,
		host: spell(c === "X" ? "02:00:00:00:00:AA" : "02:00:00:00:00:BB"),
		login: "nobody",
		password: null,
		note: `${c}: ${note}`,
		agent: via,
	});
	const c2 = agent("C", at(2), "lab-agent");
	const c1 = agent("C", at(2), "lab-agent-noromon");
	return [
		agent("A, H and I", at(0)),
		target("A", at(0)),
		agent("B", at(1), "lab-agent-noromon"),
		agent("B", at(1), "lab-agent"),
		target("B", at(1)),
		// In the file the higher id comes first.
		c1,
		c2,
		target("C", at(2)),
		target("D", at(3)),
		agent("E", at(4), "lab-agent", { password: null }),
		target("E", at(4)),
		agent("F", at(5, "localhost")),
		target("F", at(5)),
		agent("G", at(6), "lab-agent", { agent: at(6) }),
		target("G", at(6)),
		// Not to connect to, only to see which rows WinBox keeps. X: one address
		// and user with two agents, the higher id first. Y: the same address in
		// both cases.
		merge("X", "first in the file, higher id", at(0), ++id + 1),
		merge("X", "second in the file, lower id", at(1), id++),
		merge("Y", "upper case", at(0), ++id),
		merge("Y", "lower case", at(0), ++id, (host) => host.toLowerCase()),
	];
}

function readCdb(path: string): Json[] {
	const b = readFileSync(path);
	if (!MAGIC.every((x, i) => b[i] === x))
		throw new Error(`${path}: not an open saved list`);
	const out: Json[] = [];
	for (let p = 4; p < b.length; ) {
		const n = b.readUInt32LE(p);
		const m = decodeM2(new Uint8Array(b.subarray(p + 4, p + 4 + n)));
		const names = new Map<number, string>(
			Object.entries(KEY).map(([k, v]) => [v, k]),
		);
		out.push(
			Object.fromEntries(
				m.entries.map((e) => {
					const name = names.get(e.fullKey) ?? `0x${e.fullKey.toString(16)}`;
					if (name === "password")
						return [name, e.value === "" ? "" : REDACTED];
					return [name, e.value];
				}),
			),
		);
		p += 4 + n;
	}
	return out;
}

async function sample(path: string): Promise<never> {
	const routers = [AGENT, TARGET].map(machine);
	const write = (entry: object) =>
		appendFileSync(path, `${JSON.stringify({ wallMs: Date.now(), ...entry })}\n`);
	const read = async () =>
		Object.fromEntries(
			await Promise.all(
				routers.map(async (r) => [
					r.name,
					(await r.rows("/user/active"))
						.filter((x) => x["via"] !== "api" && x["via"] !== "rest-api")
						.map((x) => `${x["name"]} ${x["via"]} ${x["address"] ?? ""}`)
						.sort(),
				]),
			),
		);
	let last = "";
	for (;;) {
		try {
			const active = await read();
			const text = JSON.stringify(active);
			if (text !== last) write({ active });
			last = text;
		} catch (e) {
			// The Mac sleeping makes a request time out: log the hole, and write the next state in full.
			if (!(e instanceof DOMException && e.name === "TimeoutError")) throw e;
			write({ missed: e.name });
			last = "";
		}
		await Bun.sleep(1000);
	}
}

interface Line {
	event?: string;
	conn?: number;
	dir?: string;
	port?: number;
	user?: string;
	ok?: boolean;
	reason?: string;
	text?: string;
	tMs: number;
	wallMs: number;
	hex?: string;
	cmd?: number | null;
	reqId?: number | null;
	entries?: Array<{ key: string; tcode: string; value: unknown }>;
}
function summary(dir: string): void {
	const ports = new Map<number, number>();
	const asked = new Set<string>();
	const counts = new Map<string, number>();
	const say = (l: Line, text: string) =>
		console.log(
			`${(l.tMs / 1000).toFixed(1).padStart(7)}s c${l.conn} :${ports.get(l.conn ?? 0) ?? "?"} ${text}`,
		);
	for (const raw of readFileSync(join(dir, "capture.jsonl"), "utf8")
		.trim()
		.split("\n")) {
		const l = JSON.parse(raw) as Line;
		if (l.event === "accept") ports.set(l.conn ?? 0, l.port ?? 0);
		if (l.event) {
			if (l.conn !== undefined)
				say(l, `${l.event} ${l.user ?? ""}${l.ok ?? ""}${l.text ?? ""}${l.reason ?? ""}`);
			continue;
		}
		const key = `c${l.conn} ${l.dir}`;
		counts.set(key, (counts.get(key) ?? 0) + 1);
		if (l.cmd === CMD_ROMON_CONNECT) {
			asked.add(`${l.conn}/${l.reqId}`);
			say(
				l,
				`2001 ${l.entries?.map((e) => `${e.key}:${e.tcode}=${JSON.stringify(e.value)}`).join(" ")}`,
			);
		} else if (l.hex && l.dir === "s2c") {
			const m = decodeM2(new Uint8Array(Buffer.from(l.hex, "hex")));
			const req = findEntry(m, 0xff0006)?.value;
			if (asked.delete(`${l.conn}/${req}`))
				say(
					l,
					`reply ${m.entries.map((e) => `0x${e.fullKey.toString(16)}=${JSON.stringify(e.value)}`).join(" ")}`,
				);
		}
	}
	console.log([...counts].map(([k, n]) => `${k}: ${n}`).join(", "));
}

// ── evidence for the repo ───────────────────────────────────────────────
const linesOf = (path: string) =>
	readFileSync(path, "utf8")
		.trim()
		.split("\n")
		.map((l) => JSON.parse(l) as Line);
/** A decoded value as JSON: bytes as hex, messages as their entries. */
function plain(v: unknown): unknown {
	if (v instanceof Uint8Array) return `hex:${Buffer.from(v).toString("hex")}`;
	if (typeof v === "bigint") return v.toString();
	if (Array.isArray(v)) return v.map(plain);
	if (v && typeof v === "object" && "entries" in v)
		return entriesOf(v as ReturnType<typeof decodeM2>);
	return v;
}
const entriesOf = (m: ReturnType<typeof decodeM2>) =>
	m.entries.map((e) => ({
		key: `0x${e.fullKey.toString(16).padStart(6, "0")}`,
		tcode: `0x${e.tcode.toString(16)}`,
		value: plain(e.value),
	}));
const decoded = (l: Line) =>
	l.entries ??
	entriesOf(decodeM2(new Uint8Array(Buffer.from(l.hex ?? "", "hex"))));
const SYS_TO = "0xff0001";
const SYS_REQID = "0xff0006";
const entryOf = (l: Line, key: string) =>
	decoded(l).find((e) => e.key === key)?.value;

/**
 * The GUI cases from the captures, offline. gui-sessions.jsonl: each session
 * with the agent, its login, connects and end. gui-neighbors.jsonl: the
 * messages behind the neighbor list. control-sessions.json: who was logged in
 * when. control-lists.json: the lists as written and as WinBox saved them.
 * The proxy redacted keys 7 and 8 of command 2001 before it wrote them.
 */
function evidence(transcripts: string): void {
	const out = (name: string, text: string) =>
		writeFileSync(join(import.meta.dir, name), text);
	const jsonl = (rows: unknown[]) =>
		rows.map((r) => `${JSON.stringify(r)}\n`).join("");
	const gui: Json[] = [];
	for (const [list, dir] of [[1, "w6"], [2, "w6-2"]] as const) {
		const lines = linesOf(join(transcripts, dir, "capture.jsonl"));
		const byConn = Map.groupBy(
			lines.filter((l) => l.conn !== undefined),
			(l) => l.conn as number,
		);
		for (const [conn, own] of byConn) {
			const event = (name: string) => own.find((l) => l.event === name);
			const start = event("accept") as Line;
			const login = event("phase1");
			if (!login) continue; // a port check of ours, not WinBox
			const s = (l?: Line) => (l ? Math.round(l.tMs - start.tMs) / 1000 : null);
			const messages = own.filter((l) => !l.event);
			const connects = messages
				.filter((l) => l.cmd === CMD_ROMON_CONNECT)
				.map((l) => {
					const reply = messages.find(
						(r) =>
							r.dir === "s2c" &&
							r.tMs >= l.tMs &&
							entryOf(r, SYS_REQID) === l.reqId,
					);
					return {
						"at s": s(l),
						request: decoded(l),
						"reply after ms": reply ? Math.round(reply.tMs - l.tMs) : null,
						reply: reply ? decoded(reply) : null,
					};
				});
			const last = messages.filter((l) => l.dir === "c2s").slice(-3);
			gui.push({
				list,
				conn,
				at: new Date(start.wallMs).toISOString(),
				"agent port": start.port,
				user: login.user,
				refused: event("refused")?.text ?? null,
				connects,
				"last sent": last.map((l) => ({
					"at s": s(l),
					to: entryOf(l, SYS_TO),
					command: entryOf(l, "0xff0007"),
				})),
				"closed after s": s(event("close")),
			});
		}
	}
	out("gui-sessions.jsonl", jsonl(gui));
	out(
		"gui-neighbors.jsonl",
		jsonl(
			linesOf(join(transcripts, "w6-2", "capture.jsonl"))
				.filter((l) => l.conn === NEIGHBORS_CONN && !l.event)
				.slice(0, 16)
				.map((l) => ({ dir: l.dir, tMs: Math.round(l.tMs), entries: decoded(l) })),
		),
	);
	out(
		"control-sessions.json",
		`${JSON.stringify(
			{
				note: "changes of /user/active without api and rest-api, read once a second",
				changes: linesOf(join(transcripts, "w6", "active.jsonl")).map(
					({ wallMs, ...rest }) => ({ at: new Date(wallMs).toISOString(), ...rest }),
				),
			},
			null,
			"\t",
		)}\n`,
	);
	const list = (name: string) =>
		readCdb(join(transcripts, "w6", name)).map((r) => ({
			...r,
			password: r["password"] === "" ? "none" : "saved",
			"entry order": Object.keys(r).join(" "),
		}));
	out(
		"control-lists.json",
		`${JSON.stringify(
			{
				"first list, as written": list("w6-cases-as-written.cdb"),
				"second list, as written": list("w6-cases-2-as-written.cdb"),
				"second list, as WinBox 4.5 saved it":
					list("w6-cases-2-saved-by-winbox.cdb"),
			},
			null,
			"\t",
		)}\n`,
	);
}
/** The session in which the user opened the neighbor list, second list. */
const NEIGHBORS_CONN = 18;

/** The sessions of case K, second list. */
const WINDOW_CONNS = [19, 20, 21];
/** What each window got after another one had closed, and when the links went. */
function windows(transcripts: string): void {
	const lines = linesOf(join(transcripts, "w6-2", "capture.jsonl"));
	const start = lines.find((l) => l.conn === WINDOW_CONNS[0]) as Line;
	const s = (l: Line) => Math.round(l.tMs - start.tMs) / 1000;
	const own = WINDOW_CONNS.map((c) => lines.filter((l) => l.conn === c));
	const closes = own.map((w) => w.find((l) => l.event === "close") as Line);
	const active = linesOf(join(transcripts, "w6", "active.jsonl")) as unknown as {
		wallMs: number;
		active?: Record<string, string[]>;
	}[];
	const last = Math.max(...closes.map((l) => l.wallMs));
	const gone = active.find((a) => a.wallMs >= last && a.active?.[TARGET]?.length === 0);
	writeFileSync(
		join(import.meta.dir, "gui-windows.json"),
		`${JSON.stringify(
			{
				note: "case K: three windows to one target with `open in new`; s from the first TCP open",
				windows: own.map((w, i) => ({
					"opened at s": s(w[0] as Line),
					connects: w
						.filter((l) => l.cmd === CMD_ROMON_CONNECT)
						.map((l) => {
							const reply = w.find(
								(x) => x.dir === "s2c" && x.tMs >= l.tMs && entryOf(x, SYS_REQID) === l.reqId,
							) as Line;
							return {
								"at s": s(l),
								link: entryOf(reply, "0xfe0001") ?? null,
								errno: entryOf(reply, "0xff0008") ?? null,
							};
						}),
					"closed at s": s(closes[i] as Line),
					"messages from the router after another window had closed": closes
						.filter((c) => c !== closes[i] && c.tMs < (closes[i] as Line).tMs)
						.map((c) => w.filter((l) => l.dir === "s2c" && l.tMs > c.tMs).length),
				})),
				"the target's sessions were all gone, s after the last window closed": gone
					? Math.round((gone.wallMs - last) / 1000)
					: null,
			},
			null,
			"\t",
		)}\n`,
	);
}

const [cmd, path] = process.argv.slice(2);
if (!cmd || !path) throw new Error("usage: w6.ts users|files|sample|summary|evidence|windows|cdb <path>");
if (cmd === "users") {
	const router = machine(TARGET);
	const writes: Json[] = [];
	for (const c of CASES) {
		const body = { name: `case-${c}`, group: "full" };
		const command = `/user/add name=${body.name} group=full password=PLACEHOLDER`;
		const checked = explain(command);
		if (checked["verdict"] !== "pass") throw new Error(`w6: ${command} refused`);
		await router.rest.rest("PUT", "/user", {
			...body,
			password: labSecret(body.name),
		});
		writes.push({ router: TARGET, command, accepted: true });
	}
	writeFileSync(path, `${JSON.stringify({ writes }, null, "\t")}\n`);
	console.log(`${writes.length}w`);
} else if (cmd === "files") {
	const id = (await machine(TARGET).rest.rest("GET", "/tool/romon")) as Json;
	const targetId = String(id["current-id"]).toUpperCase();
	mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
	writeFileSync(
		path,
		Buffer.concat([Buffer.from(MAGIC), ...rows(targetId).map(encodeRow)]),
		{ mode: 0o600, flag: "wx" },
	);
	console.log(`${path}: target ${targetId}`);
} else if (cmd === "sample") await sample(path);
else if (cmd === "summary") summary(path);
else if (cmd === "evidence") evidence(path);
else if (cmd === "windows") windows(path);
else if (cmd === "cdb")
	for (const r of readCdb(path)) console.log(JSON.stringify(r));
else throw new Error(`w6: unknown command ${cmd}`);
