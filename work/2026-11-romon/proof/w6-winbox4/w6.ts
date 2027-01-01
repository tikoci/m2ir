// cspell:ignore noromon
/**
 * W6: WinBox 4 against a RoMON agent, through the decrypting proxy.
 *
 *   bun w6.ts files <dir>      write w6-cases.cdb, the saved list WinBox opens
 *   bun w6.ts sample <file>    log changes of /user/active on both routers
 *   bun w6.ts summary <dir>    one line per event of <dir>/capture.jsonl
 *   bun w6.ts cdb <file>       the records of a saved list, without passwords
 *
 * The list holds lab passwords, so it is written for this user only and
 * never into the repo.
 */
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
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
import { readSecrets } from "../../harness/lab-secrets.ts";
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
		login: "lab-target",
		password: secret("lab-target"),
		note: `CASE ${c}`,
		agent: via,
		...more,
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
		target("H", at(0), { password: "Lab-wrong-password" }),
		target("I", at(0), { host: "02:00:00:00:00:99" }),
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
	let last = "";
	for (;;) {
		const active = Object.fromEntries(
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
		const text = JSON.stringify(active);
		if (text !== last)
			appendFileSync(path, `${JSON.stringify({ wallMs: Date.now(), active })}\n`);
		last = text;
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

const [cmd, path] = process.argv.slice(2);
if (!cmd || !path) throw new Error("usage: w6.ts files|sample|summary|cdb <path>");
if (cmd === "files") {
	const id = (await machine(TARGET).rest.rest("GET", "/tool/romon")) as Json;
	const targetId = String(id["current-id"]).toUpperCase();
	mkdirSync(path, { recursive: true, mode: 0o700 });
	const file = join(path, "w6-cases.cdb");
	writeFileSync(
		file,
		Buffer.concat([Buffer.from(MAGIC), ...rows(targetId).map(encodeRow)]),
		{ mode: 0o600, flag: "wx" },
	);
	console.log(`${file}: target ${targetId}`);
} else if (cmd === "sample") await sample(path);
else if (cmd === "summary") summary(path);
else if (cmd === "cdb")
	for (const r of readCdb(path)) console.log(JSON.stringify(r));
else throw new Error(`w6: unknown command ${cmd}`);
