// cspell:ignore centrs
/**
 * R1 and R2: change one property at a time and record which bytes of the
 * discovery exchange move. See leg-r1-r2.yaml.
 *
 *   bun r1r2.ts
 */
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type FrameRecord,
	readCaptureFile,
} from "../../harness/decode-pcap.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { Router } from "../../harness/lab-setup.ts";
import { field } from "../../harness/overlay.ts";

type Json = Record<string, unknown>;
type Row = Record<string, string>;
const QUIET_MS = 60_000;

const save = (name: string, value: unknown) =>
	writeFileSync(
		join(import.meta.dir, name),
		`${JSON.stringify(value, null, "\t")}\n`,
	);
const [recorded, live] = [recordedMachines(), liveMachines()];
const machine = (name: string) => {
	const m = requireOwned(name, recorded, live);
	const pcap = m.captures?.["ether2"];
	const nic = m.networks[1]?.mac;
	if (!pcap || !nic) throw new Error(`r1r2: no capture for ${name}`);
	return { router: new Router(name), pcap, nic };
};
const agent = machine(AGENT);
const target = machine(TARGET);

interface Change {
	id: string;
	at: typeof agent;
	path: string;
	body: (value: string) => Json;
	a: string;
	b: string;
}
const CHANGES: Change[] = [
	{
		id: "target-identity",
		at: target,
		path: "/system/identity/set",
		body: (name) => ({ name }),
		a: "romon-target",
		b: "Bravo-7",
	},
	{
		id: "target-romon-id",
		at: target,
		path: "/tool/romon/set",
		body: (id) => ({ id }),
		a: "00:00:00:00:00:00",
		b: "02:0B:0B:0B:0B:0B",
	},
	{
		id: "target-port-cost",
		at: target,
		path: "/tool/romon/port/set",
		body: (cost) => ({ numbers: "*1", cost }),
		a: "100",
		b: "1234",
	},
	{
		id: "agent-port-cost",
		at: agent,
		path: "/tool/romon/port/set",
		body: (cost) => ({ numbers: "*1", cost }),
		a: "100",
		b: "777",
	},
	{
		id: "target-mtu",
		at: target,
		path: "/interface/ethernet/set",
		body: (mtu) => ({ numbers: "ether2", mtu }),
		a: "1500",
		b: "1400",
	},
];

/** The agent's capture from a byte offset on. */
function framesSince(offset: number): FrameRecord[] {
	const file = readFileSync(agent.pcap);
	return readCaptureFile(
		Buffer.concat([file.subarray(0, 24), file.subarray(offset)]),
		agent.nic,
		`${AGENT}/ether2`,
	).records;
}
const typeOf = (r: FrameRecord) => Number(field(r.decode, "header.type"));

interface Step {
	step: string;
	cli: Row | undefined;
	frames: FrameRecord[];
}
const steps: Step[] = [];

/** One discovery from the agent: CLI row, and the first frame of each kind. */
async function discover(step: string): Promise<void> {
	const offset = statSync(agent.pcap).size;
	const rows = (await agent.router.rest("POST", "/tool/romon/discover", {
		duration: "3s",
	})) as Row[];
	await Bun.sleep(300);
	const first = new Map<string, FrameRecord>();
	for (const r of framesSince(offset)) {
		if (typeOf(r) > 2) continue;
		const kind = `${typeOf(r)} ${r.direction} ${field(r.decode, "route.count")}`;
		if (!first.has(kind)) first.set(kind, r);
	}
	steps.push({ step, cli: rows.at(-1), frames: [...first.values()] });
	console.log(step, JSON.stringify(rows.at(-1)), [...first.keys()]);
}

const strip = (row: Json) =>
	Object.fromEntries(
		Object.entries(row).filter(([k]) => !/^(rx|tx|driver|fp)-/.test(k)),
	);
async function snapshot(): Promise<Json> {
	const read = async ({ router }: typeof agent) => ({
		romon: await router.rest("GET", "/tool/romon"),
		port: await router.rest("GET", "/tool/romon/port"),
		identity: await router.rest("GET", "/system/identity"),
		ether2: strip(
			(await router.rest("GET", "/interface/ethernet/ether2")) as Json,
		),
	});
	const [a, t] = await Promise.all([read(agent), read(target)]);
	return { [AGENT]: a, [TARGET]: t };
}

function explain(c: Change, value: string): Json {
	const args = Object.entries(c.body(value)).map(([k, v]) => `${k}=${v}`);
	const command = `${c.path} ${args.join(" ")}`;
	const r = Bun.spawnSync(["centrs", "explain", command, "--json"]);
	const { ok, data } = JSON.parse(r.stdout.toString()) as {
		ok: boolean;
		data?: { verdict?: string };
	};
	return { router: c.at.router.name, command, ok, verdict: data?.verdict };
}

const explained = CHANGES.flatMap((c) => [explain(c, c.b), explain(c, c.a)]);
save("explain.json", explained);
if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
	throw new Error("centrs rejected a command; see explain.json");

const before = await snapshot();
save("control-baseline.json", before);

const quietFrom = statSync(agent.pcap).size;
await Bun.sleep(QUIET_MS);
const quiet: Record<string, number> = {};
for (const r of framesSince(quietFrom)) {
	const key = `type ${typeOf(r)}, stream type ${field(r.decode, "stream.type")}`;
	quiet[key] = (quiet[key] ?? 0) + 1;
}
console.log("quiet", quiet);

const writes: Json[] = [];
async function write(c: Change, value: string): Promise<boolean> {
	requireOwned(c.at.router.name, recordedMachines(), liveMachines());
	const w: Json = { change: c.id, value, accepted: true };
	try {
		await c.at.router.rest("POST", c.path, c.body(value));
	} catch (e) {
		w["accepted"] = false;
		w["error"] = String(e);
	}
	writes.push(w);
	await Bun.sleep(500);
	return w["accepted"] === true;
}

await discover("unchanged-1");
await discover("unchanged-2");
for (const c of CHANGES) {
	if (!(await write(c, c.b))) {
		console.log(c.id, "rejected");
		continue;
	}
	// Restore first, then let a failed discovery surface.
	const failed = await discover(`${c.id}=B`).then(
		() => null,
		(e: unknown) => e,
	);
	if (!(await write(c, c.a)))
		throw new Error(`r1r2: restore of ${c.id} rejected, stopping`);
	if (failed) throw failed;
	await discover(`${c.id}=A`);
}

const after = await snapshot();
save("control-run.json", {
	quiet: { ms: QUIET_MS, frames: quiet },
	writes,
	restored: JSON.stringify(after) === JSON.stringify(before),
	after,
	cli: Object.fromEntries(steps.map((s) => [s.step, s.cli])),
});
writeFileSync(
	join(import.meta.dir, "step-r2-discovery.jsonl"),
	steps
		.flatMap((s) => s.frames.map((f) => ({ step: s.step, ...f })))
		.map((r) => `${JSON.stringify(r)}\n`)
		.join(""),
);
console.log(`${writes.filter((w) => w["accepted"]).length}w`);
