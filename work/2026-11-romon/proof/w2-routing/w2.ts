// cspell:ignore centrs reqid
/**
 * W2: requests, writes, paged reads and pushes through [2, link, ...], next to
 * the same on a direct session. See leg-w2.yaml.
 *
 *   bun w2.ts
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type EncEntry,
	encBool,
	encBytes16,
	encStr,
	encU32,
	findEntry,
	type M2Message,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	buildRequest,
	CMD_GET,
	CMD_GETALL,
	CMD_GETOBJ,
} from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { losslessMessage } from "../../../2026-11-winbox-attributes/harness/capture.ts";
import { getAllPages } from "../../../2026-11-winbox-attributes/harness/paging.ts";
import type {
	PumpOutcome,
	PumpRecord,
} from "../../../2026-11-winbox-attributes/harness/pump.ts";
import {
	evidenceName,
	inFlight,
	removeRows,
	requireNoRows,
	withCleanup,
} from "../../harness/cleanup.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { explain, Router } from "../../harness/lab-setup.ts";
import { pcapEnd } from "../../harness/pcap.ts";
import {
	AgentSession,
	connectFields,
	linkPath,
	type TranscriptRecord,
} from "../../harness/relay.ts";

type Json = Record<string, unknown>;
const MAX_CONNECTS = 15;
const LIST = "m2ir-w2";
const ROWS = [20, 35];
const [ADDOBJ, REMOVEOBJ, GETPOLICIES] = [0xfe0005, 0xfe0006, 0xfe0001];
const [NOTIFY, SUBSCRIBE, UNSUBSCRIBE] = [0xfe000b, 0xfe0012, 0xfe0013];
const [ROW_ID, COUNT, START, WORD, NAME] = [
	0xfe0001, 0xfe0004, 0xfe0003, 0xfe000c, 0xfe0010,
];
const BULK = 300;
const IN_FLIGHT = 20;

const save = (name: string, value: unknown) =>
	writeFileSync(
		join(import.meta.dir, name),
		`${JSON.stringify(value, null, "\t")}\n`,
	);
const owned = (name: string) =>
	requireOwned(name, recordedMachines(), liveMachines());
const winboxPort = (name: string) =>
	(owned(name) as unknown as { ports: { winbox: { host: number } } }).ports
		.winbox.host;
const romonId = (name: string) => owned(name).networks[1]?.mac ?? "";
const onTarget = new Router(TARGET);
const rest: Record<string, Router> = {
	[AGENT]: new Router(AGENT),
	[TARGET]: onTarget,
};
const results: Json = {};
const records: TranscriptRecord[] = [];
let writes = 0;
let connects = 0;

// ── read-only users ─────────────────────────────────────────────────────
const RO = { [AGENT]: "read,winbox,romon", [TARGET]: "read,winbox" };
const setup = Object.entries(RO).flatMap(([router, policy]) => [
	{ router, path: "/user/group", body: { name: "lab-ro", policy } },
	{ router, path: "/user", body: { name: `${router}-ro`, group: "lab-ro" } },
]);
const text = (path: string, body: Json) =>
	`${path}/add ${Object.entries(body)
		.map(([k, v]) => `${k}=${v}`)
		.join(" ")}`;
const REST_ROW = { list: LIST, address: "198.51.100.200" };
const explained = [
	...setup.map((w) =>
		explain(
			text(w.path, w.body) + (w.path === "/user" ? " password=PLACEHOLDER" : ""),
		),
	),
	explain(text("/ip/firewall/address-list", REST_ROW)),
	explain("/ip/firewall/address-list/remove numbers=*1"),
];
save("explain.json", explained);
if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
	throw new Error("centrs rejected a command; see explain.json");

const snapshot = async () =>
	Object.fromEntries(
		await Promise.all(
			[AGENT, TARGET].map(async (n) => [
				n,
				{
					"address-list": await rest[n]?.rest(
						"GET",
						"/ip/firewall/address-list",
					),
					users: (
						(await rest[n]?.rest("GET", "/user")) as Array<Record<string, string>>
					).map((u) => `${u["name"]}:${u["group"]}`),
				},
			]),
		),
	);
const before = await snapshot();
for (const w of setup) {
	owned(w.router);
	const existing = (await rest[w.router]?.rest("GET", w.path)) as Json[];
	if (existing.some((x) => x["name"] === w.body.name)) continue;
	await rest[w.router]?.rest(
		"PUT",
		w.path,
		w.path === "/user"
			? { ...w.body, password: labSecret(w.body.name) }
			: w.body,
	);
	writes++;
}

// ── sessions ────────────────────────────────────────────────────────────
const secrets = Object.values(readSecrets());
const sessions: AgentSession[] = [];
async function open(label: string, router: string, user: string) {
	const s = await AgentSession.open(
		{
			host: "127.0.0.1",
			port: winboxPort(router),
			user,
			pass: labSecret(user),
		},
		{ label, secrets, onRecord: (r) => records.push(r) },
	);
	sessions.push(s);
	return s;
}
async function link(
	s: AgentSession,
	user: string,
	o: { to?: string; via?: number[]; fields?: EncEntry[] } = {},
): Promise<number> {
	if (++connects > MAX_CONNECTS) throw new Error("w2: connect budget spent");
	const fields =
		o.fields ??
		connectFields({
			romonId: romonId(o.to ?? TARGET),
			user,
			pass: labSecret(user),
		});
	if (o.via) {
		const r = await s.request(o.via, 2001, fields, { timeoutMs: 12_000 });
		const id =
			r.status === "ok" ? findEntry(r.reply, ROW_ID)?.value : undefined;
		if (typeof id !== "number")
			throw new Error(`w2: nested connect ${r.status}`);
		return id;
	}
	const r = await s.connect(fields, { note: `connect ${user}` });
	if (r.status !== "open") throw new Error(`w2: connect ${user} ${r.status}`);
	return r.link;
}

async function leg() {
const direct = await open("direct", TARGET, "lab-target");
const a = await open("a", AGENT, "lab-agent");
const l1 = await link(a, "lab-target");
const l2 = await link(a, "lab-target");

const trace = (o: PumpOutcome) =>
	o.status === "timeout" ? null : (findEntry(o.reply, 0xff001c)?.value ?? null);
const brief = (o: PumpOutcome): Json =>
	o.status === "timeout"
		? { status: "timeout", ms: o.waitedMs }
		: {
				status: o.status,
				ms: Math.round(o.rx.tMs - o.tx.tMs),
				from: o.rx.from,
				...(o.errno === null ? {} : { errno: `0x${o.errno.toString(16)}` }),
				...(o.errstr === null ? {} : { errstr: o.errstr }),
			};

// ── S1: the same requests, direct twice and relayed ─────────────────────
const ENVELOPE = new Set([0xff0001, 0xff0002, 0xff0006, 0xff001c]);
const body = (o: PumpOutcome): Map<string, string> =>
	new Map(
		o.status === "timeout"
			? []
			: o.reply.entries
					.filter((e) => !ENVELOPE.has(e.fullKey))
					.map((e) => [
						`0x${e.fullKey.toString(16)}/${e.tcode.toString(16)}`,
						JSON.stringify(losslessMessage({ ...o.reply, entries: [e] })),
					]),
	);
const differs = (x: PumpOutcome, y: PumpOutcome): string[] => {
	const [p, q] = [body(x), body(y)];
	return [...new Set([...p.keys(), ...q.keys()])].filter(
		(k) => p.get(k) !== q.get(k),
	);
};
const word = encU32(WORD, 0x1004000f);
const REQUESTS: Array<[string, number[], number, EncEntry[]]> = [
	["identity", [24, 1], CMD_GET, []],
	["resource", [24, 2], CMD_GET, []],
	["interfaces", [20, 0], CMD_GETALL, [word]],
	["interfaces, config only", [20, 0], CMD_GETALL, []],
	["interfaces, first row", [20, 0], CMD_GETALL, [encU32(COUNT, 1)]],
	["addresses", [20, 1], CMD_GETALL, []],
	["one interface", [20, 0], CMD_GETOBJ, [encU32(ROW_ID, 2)]],
	["policies", [20, 0], GETPOLICIES, []],
	["sessions", [13, 4], CMD_GETALL, []],
	["no such row", [20, 1], CMD_GETOBJ, [encU32(ROW_ID, 0x7777)]],
	["no such command", [24, 1], 0x7777, []],
	["no such handler", [20, 999], CMD_GET, []],
	["no such process", [250, 1], CMD_GET, []],
];
results["S1-same-request"] = [];
for (const [name, path, cmd, extra] of REQUESTS) {
	const o = { note: `S1 ${name}`, timeoutMs: 3000 };
	const d1 = await direct.request(path, cmd, extra, o);
	const d2 = await direct.request(path, cmd, extra, o);
	const r = await a.request(linkPath(l1, path), cmd, extra, o);
	(results["S1-same-request"] as Json[]).push({
		name,
		path,
		direct: brief(d1),
		relayed: brief(r),
		"differs-between-direct-runs": differs(d1, d2),
		"differs-relayed": differs(d2, r),
		traces: { direct: trace(d1), relayed: trace(r) },
	});
}

// ── writes ──────────────────────────────────────────────────────────────
const row = (host: number): EncEntry[] => {
	// 198.51.100.0/24 and 203.0.113.0/24, least significant byte first.
	const [x, y, z] = host < 256 ? [198, 51, 100] : [203, 0, 113];
	const v = (x | (y << 8) | (z << 16) | ((host & 255) << 24)) >>> 0;
	return [
		{ fullKey: 3, tcode: 0x08, value: v },
		{ fullKey: 4, tcode: 0x08, value: v },
		encStr(NAME, LIST),
	];
};
const idOf = (o: PumpOutcome) =>
	o.status === "ok" ? Number(findEntry(o.reply, ROW_ID)?.value) : null;
async function add(s: AgentSession, path: number[], host: number, note: string) {
	const o = await s.request(path, ADDOBJ, row(host), { note });
	if (o.status === "ok") writes++;
	return o;
}
const via = (l: number) => linkPath(l, ROWS);
owned(TARGET);
const added: number[] = [];
const keep = (o: PumpOutcome) => {
	const id = idOf(o);
	if (id !== null) added.push(id);
	return brief(o);
};
const history = async () =>
	((await onTarget.rest("GET", "/system/history")) as Json[]).slice(0, 1);
const s2: Json = {};
s2["relayed"] = keep(await add(a, via(l1), 1, "S2 add, relayed"));
s2["relayed-history"] = await history();
s2["direct"] = keep(await add(direct, ROWS, 2, "S2 add, direct"));
s2["direct-history"] = await history();
s2["log"] = ((await onTarget.rest("GET", "/log")) as Json[])
	.filter((l) => /address list|lab-target|romon/i.test(String(l["message"])))
	.slice(-8)
	.map((l) => ({ topics: l["topics"], message: l["message"] }));
results["S2-attribution"] = s2;

// ── S3: whose rights ────────────────────────────────────────────────────
const lRo = await link(a, "romon-target-ro");
const b = await open("b", AGENT, "romon-agent-ro");
const lb = await link(b, "lab-target");
results["S3-rights"] = {
	"agent full, target read-only": keep(
		await add(a, via(lRo), 3, "S3 target user read-only"),
	),
	"the same link reads": brief(
		await a.request(linkPath(lRo, [24, 1]), CMD_GET),
	),
	"agent read-only, target full": keep(
		await add(b, via(lb), 4, "S3 agent user read-only"),
	),
	"agent read-only, on the agent itself": brief(
		await b.request(ROWS, ADDOBJ, row(5), { note: "S3 control, on the agent" }),
	),
};

// ── S4: pushes on two links ─────────────────────────────────────────────
const push = (r: PumpRecord) => r.direction === "rx" && r.reqId === null;
const pushes = async (s: AgentSession) => {
	await Bun.sleep(1500);
	return s.take(push).map((r) => {
		return { cmd: `0x${r.cmd?.toString(16)}`, from: r.from };
	});
};
const s4: Json = {};
s4["earlier"] = await pushes(a);
const snap = [encBool(0xff0017, true)];
s4["subscribe"] = [
	brief(await a.request(via(l1), SUBSCRIBE, snap, { note: "S4 link 1" })),
	brief(await a.request(via(l2), SUBSCRIBE, snap, { note: "S4 link 2" })),
];
s4["after-subscribe"] = await pushes(a);
const restRow = (await onTarget.rest(
	"PUT",
	"/ip/firewall/address-list",
	REST_ROW,
)) as Record<string, string>;
writes++;
s4["after-add"] = await pushes(a);
s4["unsubscribe-link-1"] = brief(await a.request(via(l1), UNSUBSCRIBE));
await onTarget.rest(
	"DELETE",
	`/ip/firewall/address-list/${restRow[".id"]}`,
);
writes++;
s4["after-remove"] = await pushes(a);
s4["unsubscribe-link-2"] = brief(await a.request(via(l2), UNSUBSCRIBE));
results["S4-pushes"] = { ...s4, links: { l1, l2 }, NOTIFY: `0x${NOTIFY.toString(16)}` };

// ── S5: many writes in flight, then a paged read ────────────────────────
const tally = (os: PumpOutcome[]) =>
	os.reduce<Record<string, number>>((t, o) => {
		const k = o.status === "timeout" ? "timeout" : `${o.status} ${o.errno ?? ""}`;
		t[k.trim()] = (t[k.trim()] ?? 0) + 1;
		return t;
	}, {});
const pagesOf = async (s: AgentSession, path: number[]) => {
	const sizes: number[] = [];
	const r = await getAllPages(async (start) => {
		const o = await s.request(
			path,
			CMD_GETALL,
			start === null ? [] : [encU32(START, start)],
			{ note: "S5 page" },
		);
		if (o.status === "timeout") throw new Error("w2: page timeout");
		sizes.push(o.rx.plaintextHex.length / 2);
		return o.status === "ok"
			? { status: "ok", page: o.reply }
			: { status: "error", page: o.reply, errno: o.errno, errstr: o.errstr };
	});
	return { r, sizes };
};
const t0 = performance.now();
const adds = await inFlight(
	Array.from({ length: BULK }, (_, i) => i + 10),
IN_FLIGHT,
	async (h) => {
		// A refusal or a timeout is a failure here: it stops the other adds.
		const o = await add(a, via(l1), h, "S5 add");
		if (o.status !== "ok") throw new Error(`w2: S5 add ${h} ${o.status}`);
		return o;
	},
);
const addMs = Math.round(performance.now() - t0);
for (const o of adds) keep(o);
const [relayedPages, directPages] = [
	await pagesOf(a, via(l1)),
	await pagesOf(direct, ROWS),
];
const ids = (rows: M2Message[]) => rows.map((r) => findEntry(r, ROW_ID)?.value);
const removes = await inFlight(added, IN_FLIGHT, (id) =>
	a.request(via(l1), REMOVEOBJ, [encU32(ROW_ID, id)], { note: "S5 remove" }),
);
writes += removes.filter((o) => o.status === "ok").length;
results["S5-bulk"] = {
	adds: tally(adds),
	addMs,
	removes: tally(removes),
	relayed: {
		complete: relayedPages.r.complete,
		rows: relayedPages.r.rows.length,
		pageBytes: relayedPages.sizes,
	},
	direct: {
		complete: directPages.r.complete,
		rows: directPages.r.rows.length,
		pageBytes: directPages.sizes,
	},
	sameRowIds:
		JSON.stringify(ids(relayedPages.r.rows)) ===
		JSON.stringify(ids(directPages.r.rows)),
};

// The rest of the leg runs only on a clean list.
await requireNoRows(onTarget, LIST);

// ── S6: one request id, three destinations ──────────────────────────────
const SHARED_ID = 60_000;
const read = (s: AgentSession, path: number[], reqId: number) =>
	s.send(buildRequest(path, CMD_GET, s.sourceId, reqId, []), "S6 shared id");
await Promise.all([
	read(a, linkPath(l1, [24, 1]), SHARED_ID),
	read(a, linkPath(l2, [24, 1]), SHARED_ID),
	read(a, [24, 1], SHARED_ID),
]);
await Bun.sleep(1000);
results["S6-shared-request-id"] = a
	.take((r) => r.direction === "rx" && r.reqId === SHARED_ID)
	.map((r) => ({ from: r.from }));

// ── S7: a link id from another session ──────────────────────────────────
const c = await open("c", AGENT, "lab-agent");
const probe = (s: AgentSession, l: number, note: string) =>
	s.request(linkPath(l, [24, 1]), CMD_GET, [], { note, timeoutMs: 3000 });
results["S7-foreign-link"] = {
	"same user, other session": brief(await probe(c, l1, "S7 same user")),
	"other user": brief(await probe(b, l1, "S7 other user")),
	"low byte 0": brief(await probe(a, l1 & ~0xff, "S7 low byte 0")),
	"no such link": brief(await probe(a, 0x7f0006, "S7 no such link")),
	"own link afterwards": brief(await probe(a, l1, "S7 own link")),
};

// ── S8: what the agent forwards, on a plaintext link ────────────────────
const agentPcap = owned(AGENT).captures?.["ether2"] ?? "";
const from = pcapEnd(readFileSync(agentPcap));
const plainLink = await link(a, "", {
	fields: connectFields({
		romonId: romonId(TARGET),
		user: "",
		pass: "",
	}).filter((e) => e.fullKey === 4),
});
const forged = [
	encStr(0xff000a, "forged-user"),
	encU32(0xff000b, 0xfffffffe),
	encBytes16(0xff0013, new Uint8Array(16).fill(0x20)),
];
const glass: Array<[string, number[], number, EncEntry[]]> = [
	["plain GET", [24, 1], CMD_GET, []],
	["forged identity", [24, 1], CMD_GET, forged],
	["forged trace", [24, 1], CMD_GET, [encStr(0xff001c, "forged-trace")]],
	["SUBSCRIBE", ROWS, SUBSCRIBE, []],
];
let reqId = SHARED_ID;
for (const [name, path, cmd, extra] of glass) {
	await a.send(
		buildRequest(linkPath(plainLink, path), cmd, a.sourceId, ++reqId, extra),
		`S8 ${name}`,
	);
	await Bun.sleep(100);
}
await Bun.sleep(500);
results["S8-forwarded"] = {
	plainLink,
	sourceId: a.sourceId,
	captureFrom: from,
	sent: glass.map(([name], i) => ({ name, reqId: SHARED_ID + 1 + i })),
};

// ── S9: a link through a link ───────────────────────────────────────────
const nested = await link(a, "lab-agent", { to: AGENT, via: linkPath(l1, [2]) }).catch(
	(e: Error) => e.message,
);
if (typeof nested === "number") {
	const o = await a.request(
		linkPath(l1, linkPath(nested, [24, 1])),
		CMD_GET,
		[],
		{ note: "S9 nested identity" },
	);
	results["S9-nested"] = { nested, ...brief(o), trace: trace(o) };
} else results["S9-nested"] = { refused: nested };

const active = (await onTarget.rest("GET", "/user/active")) as Json[];
results["target-sessions"] = active
	.filter((r) => r["via"] === "winbox")
	.map(({ when: _w, ".id": _i, ...r }) => r);
}

let after: Json | null = null;
await withCleanup(leg, [
	async () => {
		owned(TARGET);
		writes += await removeRows(onTarget, LIST);
	},
	() => Promise.all(sessions.map((s) => s.close())),
	// Before any evidence is named: a snapshot that fails is a failure too.
	async () => {
		after = await snapshot();
	},
	(failure) =>
		save(evidenceName("control-results.json", failure), {
			...results,
			...(failure ? { failure: String(failure) } : {}),
		}),
	(failure) => writeFileSync(
	join(import.meta.dir, evidenceName("step-w2.jsonl", failure)),
	records
		.filter((r) => !/^S5 (add|remove)/.test(r.note ?? ""))
		.map((r) => `${JSON.stringify(r)}\n`)
		.join(""),
),
	(failure) =>
		save(evidenceName("control-w2.json", failure), {
			before,
			after,
			writes,
			connects,
		}),
]);
console.log(`${writes}w, ${connects} connects`);
