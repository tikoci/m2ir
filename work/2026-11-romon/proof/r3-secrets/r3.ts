// cspell:ignore centrs
/**
 * R3, steps 1 to 3: secrets on both routers, one arrangement at a time, and
 * which secret each captured frame was hashed with. See leg-r3.yaml.
 *
 *   bun r3.ts
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CMD_GET } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { readAuth } from "../../harness/auth.ts";
import { evidenceName, withCleanup } from "../../harness/cleanup.ts";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import {
	labSecret,
	readSecrets,
	saveSecret,
} from "../../harness/lab-secrets.ts";
import { explain, Router } from "../../harness/lab-setup.ts";
import { isRomon } from "../../harness/overlay.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import { REDACTED } from "../../harness/redact.ts";
import { AgentSession, connectFields, linkPath } from "../../harness/relay.ts";

type Json = Record<string, unknown>;
const HELLO = 5;
const LONG = 100;
if (!readSecrets()["romon-long"])
	saveSecret("romon-long", labSecret("romon-long-seed").repeat(4).slice(0, LONG));
/** Lists are written by name; the values stay in lab-secrets.ts. */
const SECRETS: Record<string, string> = {
	S1: labSecret("romon-s1"),
	S2: labSecret("romon-s2"),
	LONG: labSecret("romon-long"),
};
/** An empty entry must be quoted: REST drops it from ",x" and from ["","x"]. */
const value = (name: string) => (name === "" ? '""' : (SECRETS[name] ?? ""));

const machine = (name: string) => {
	const m = requireOwned(name, recordedMachines(), liveMachines());
	return {
		name,
		rest: new Router(name),
		pcap: m.captures?.["ether2"] ?? "",
		nic: m.networks[1]?.mac ?? "",
		winbox: (m as unknown as { ports: { winbox: { host: number } } }).ports
			.winbox.host,
	};
};
const agent = machine(AGENT);
const target = machine(TARGET);
type Machine = typeof agent;

const explained = [
	"/tool/romon/set secrets=PLACEHOLDER",
	"/tool/romon/port/set numbers=*1 secrets=PLACEHOLDER",
].map(explain);
writeFileSync(
	join(import.meta.dir, "explain.json"),
	`${JSON.stringify(explained, null, "\t")}\n`,
);
if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
	throw new Error("centrs rejected a command; see explain.json");

let writes = 0;
async function post(m: Machine, path: string, body: Json): Promise<unknown> {
	requireOwned(m.name, recordedMachines(), liveMachines());
	const r = await m.rest.rest("POST", path, body);
	writes++;
	return r;
}
/** The list as names, so that a value never reaches a file. */
const names = (list: unknown) => {
	// An absent list is not an empty one: nothing would then be known.
	if (typeof list !== "string") throw new Error("r3: no secret list in reply");
	return list === ""
		? []
		: list
				.split(",")
				.map(
					(v) =>
						Object.entries({ "": "", ...SECRETS }).find(([, s]) => s === v)?.[0] ??
						"unknown",
				);
};
async function snapshot(m: Machine): Promise<Json> {
	const romon = (await m.rest.rest("GET", "/tool/romon")) as Json;
	const ports = (await m.rest.rest("GET", "/tool/romon/port")) as Json[];
	return {
		romon: { ...romon, secrets: names(romon["secrets"]) },
		ports: ports.map((p) => ({ ...p, secrets: names(p["secrets"]) })),
	};
}

const checkpoint = () => pcapEnd(readFileSync(agent.pcap));

interface Tally {
	frames: number;
	hashed: number;
	keys: Record<string, number>;
	sequence: { first: string; last: string; rises: boolean };
}
const records: Json[] = [];

/** Every RoMON frame since the offset, by sender and type. */
function census(phase: string, offset: number): Record<string, Tally> {
	const frames = framesFrom(readFileSync(agent.pcap), offset);
	const out: Record<string, Tally> = {};
	const last = new Map<string, bigint>();
	const hellos = new Set<string>();
	for (const f of frames.filter((x) => isRomon(x.bytes))) {
		const fromAgent =
			Buffer.from(f.bytes.subarray(6, 12)).toString("hex") ===
			agent.nic.replaceAll(":", "").toLowerCase();
		const sender = fromAgent ? "agent" : "target";
		const type = f.bytes[14] ?? 0;
		const kind = `${sender} type ${type}`;
		const a = readAuth(f.bytes, SECRETS);
		const sequence = a.sequence.toString();
		let t = out[kind];
		if (!t) {
			t = out[kind] = {
				frames: 0,
				hashed: 0,
				keys: {},
				sequence: { first: sequence, last: sequence, rises: true },
			};
			const r = toFrameRecord(f, {
				nic: agent.nic,
				capturePoint: `${AGENT}/ether2`,
				t0: frames[0]?.t ?? 0,
			});
			// A hello's 16 bytes are unexplained and may derive from the secret.
			const fields = r.decode.fields.map((x) =>
				x.name === "hello.unknown" ? { ...x, value: REDACTED } : x,
			);
			const { frameHex: _unused, ...rest } = r;
			records.push({
				phase,
				...rest,
				decode: { ...r.decode, fields },
				key: a.key,
			});
		}
		t.frames++;
		if (a.hashed) t.hashed++;
		t.keys[a.key] = (t.keys[a.key] ?? 0) + 1;
		// One counter per sender, across its types.
		const before = last.get(sender);
		if (a.hashed && before !== undefined && a.sequence <= before)
			t.sequence.rises = false;
		if (a.hashed) last.set(sender, a.sequence);
		t.sequence.last = sequence;
		if (type === HELLO)
			hellos.add(Buffer.from(f.bytes.subarray(42, 58)).toString("hex"));
	}
	if (hellos.size > 0)
		results["distinct-hello-bodies"] =
			Number(results["distinct-hello-bodies"] ?? 0) + hellos.size;
	return out;
}

const results: Json = {};
const phases: Json[] = [];
const agentMac = agent.nic.replaceAll(":", "").toLowerCase();
/** Senders of a frame of this type since the offset. */
function sendersOf(type: number, offset: number): Set<string> {
	const frames = framesFrom(readFileSync(agent.pcap), offset);
	return new Set(
		frames
			.filter((f) => isRomon(f.bytes) && f.bytes[14] === type)
			.map((f) =>
				Buffer.from(f.bytes.subarray(6, 12)).toString("hex") === agentMac
					? "agent"
					: "target",
			),
	);
}
/** A changed port stays quiet until the peer's next hello, 5 s at most. */
async function settle(): Promise<number | null> {
	const offset = checkpoint();
	const t0 = performance.now();
	while (sendersOf(HELLO, offset).size < 2) {
		if (performance.now() - t0 > 6000) return null;
		await Bun.sleep(100);
	}
	return Math.round(performance.now() - t0);
}
async function discover(phase: string, extra: Json = {}): Promise<void> {
	const settledMs = await settle();
	const offset = checkpoint();
	const rows = (await agent.rest.rest("POST", "/tool/romon/discover", {
		duration: "1s",
	})) as Json[];
	await Bun.sleep(200);
	const frames = census(phase, offset);
	const p = {
		phase,
		...extra,
		settledMs,
		answered: "target type 2" in frames,
		// The CLI also lists a router that no longer answers.
		listed: rows.some((r) => r["identity"] === TARGET),
		frames,
	};
	phases.push(p);
	console.log(
		phase,
		p.answered ? "ANSWERED" : "-",
		`listed=${p.listed} settled=${settledMs}`,
		Object.entries(p.frames)
			.map(([k, t]) => `${k}: ${t.frames} ${JSON.stringify(t.keys)}`)
			.join("; "),
	);
}
const current: Record<string, string> = { [AGENT]: "", [TARGET]: "" };
async function lists(phase: string, a: string[], t: string[]): Promise<void> {
	for (const [m, list] of [
		[agent, a],
		[target, t],
	] as const) {
		const text = list.map(value).join(",");
		if (current[m.name] === text) continue;
		await post(m, "/tool/romon/set", { secrets: text });
		current[m.name] = text;
	}
	const readBack = Object.fromEntries(
		await Promise.all(
			[agent, target].map(async (m) => [
				m.name,
				names(((await m.rest.rest("GET", "/tool/romon")) as Json)["secrets"]),
			]),
		),
	);
	await discover(phase, { set: { [AGENT]: a, [TARGET]: t }, readBack });
}

const before = { [AGENT]: await snapshot(agent), [TARGET]: await snapshot(target) };
// `current` starts empty, so the routers must too.
for (const [name, b] of Object.entries(before)) {
	const used = [b["romon"] as Json, ...(b["ports"] as Json[])];
	if (used.some((x) => (x["secrets"] as string[]).length > 0))
		throw new Error(`r3: ${name} has secrets set already`);
}

async function leg() {
await lists("no secret", [], []);
await lists("agent only", ["S1"], []);
await lists("target only", [], ["S1"]);
await lists("rotation 1: both send plain, accept S1", ["", "S1"], ["", "S1"]);
await lists("rotation 2, half way", ["S1", ""], ["", "S1"]);
await lists("rotation 2", ["S1", ""], ["S1", ""]);
await lists("rotation 3, half way", ["S1"], ["S1", ""]);
await lists("rotation 3", ["S1"], ["S1"]);

// S2: a WinBox link while both use S1.
const linkFrom = checkpoint();
const session = await AgentSession.open(
	{
		host: "127.0.0.1",
		port: agent.winbox,
		user: "lab-agent",
		pass: labSecret("lab-agent"),
	},
	{ label: "r3", secrets: Object.values(readSecrets()) },
);
const link = await session.connect(
	connectFields({
		romonId: target.nic,
		user: "lab-target",
		pass: labSecret("lab-target"),
	}),
);
const read =
	link.status === "open"
		? (await session.request(linkPath(link.link, [24, 1]), CMD_GET)).status
		: null;
await session.close();
results["winbox-link"] = {
	connect: link.status,
	ms: link.ms,
	read,
	frames: census("winbox link", linkFrom),
};
console.log("link", link.status, read);

await lists("change, target ready", ["S1"], ["S1", "S2"]);
await lists("change, agent sends S2", ["S2", "S1"], ["S1", "S2"]);
await lists("mismatch", ["S2"], ["S1"]);
await lists("long secret", ["LONG"], ["LONG"]);
await lists("before port lists", ["S1"], ["S1"]);
await post(agent, "/tool/romon/port/set", { numbers: "*1", secrets: SECRETS["S2"] });
await discover("agent port list S2 over global S1");
await post(target, "/tool/romon/port/set", { numbers: "*1", secrets: SECRETS["S2"] });
await discover("both port lists S2 over global S1");

}

const save = (name: string, v: unknown) =>
	writeFileSync(
		join(import.meta.dir, name),
		`${JSON.stringify(v, null, "\t")}\n`,
	);
let after: Json = {};
let restored = false;
await withCleanup(leg, [
	// Restore: no port list, no secret. One step each, so all are tried.
	...[agent, target].flatMap((m) => [
		() => post(m, "/tool/romon/port/set", { numbers: "*1", secrets: "" }),
		() => post(m, "/tool/romon/set", { secrets: "" }),
	]),
	// Before any evidence is named: a router left changed is a failure too.
	async () => {
		// Each router on its own: one that fails must not hide the other.
		const states = await Promise.allSettled([snapshot(agent), snapshot(target)]);
		after = Object.fromEntries(
			states.map((x, i) => [
				[AGENT, TARGET][i] ?? "",
				x.status === "fulfilled" ? x.value : { unread: String(x.reason) },
			]),
		);
		restored = JSON.stringify(before) === JSON.stringify(after);
		if (!restored) throw new Error("r3: not restored, see failed-control-r3.json");
	},
	(failure) =>
		save(evidenceName("control-phases.json", failure), {
			phases,
			...results,
			...(failure ? { failure: String(failure) } : {}),
		}),
	(failure) =>
		writeFileSync(
			join(import.meta.dir, evidenceName("step-r3-frames.jsonl", failure)),
			records.map((r) => `${JSON.stringify(r)}\n`).join(""),
		),
	(failure) =>
		save(evidenceName("control-r3.json", failure), {
			before,
			after,
			restored,
			writes,
		}),
]);
console.log(`${writes}w, restored ${restored}`);
