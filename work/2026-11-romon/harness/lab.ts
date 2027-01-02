/**
 * The RoMON lab (plan, Lab shape): two routers on a link, or three in a ring.
 *
 *   bun lab.ts up [--ring] [--version 7.25.3] [--target-version 7.25.3]
 *   bun lab.ts check          ownership, state and capture files
 *   bun lab.ts down           remove this track's machines and links
 *
 * Topology: each router has a `user` NIC (ether1, management) and one end of
 * a socket link on ether2, in the ring also on ether3:
 *
 *   agent ether2 - l1 - ether2 middle ether3 - l2 - ether2 target
 *   agent ether3 - l3 - ether3 target      (lab-setup.ts leaves it disabled)
 *
 * User NICs share no L2, so RoMON can reach the target only over the links.
 * Every end records a pcap. Captures and credentials stay in lab-secrets.ts
 * LAB_DIR, outside the repo.
 *
 * `up` refuses a name that already exists and records each machine it creates
 * in handoff.yaml, which is what makes later writes approval-free. It creates
 * and starts the routers and changes nothing else on them.
 */
import { mkdirSync } from "node:fs";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
	saveMachines,
} from "./lab-machines.ts";
import { CAPTURE_DIR } from "./lab-secrets.ts";

/** Another prefix, and another M2IR_ROMON_LAB, for a second lab beside this one. */
const PREFIX = process.env["M2IR_ROMON_PREFIX"] ?? "romon";
export const AGENT = `${PREFIX}-agent`;
export const TARGET = `${PREFIX}-target`;
export const MIDDLE = `${PREFIX}-middle`;
const [L1, L2, L3] = [`${PREFIX}-l1`, `${PREFIX}-l2`, `${PREFIX}-l3`];
/** The links of each router, from ether2 on. */
type Topology = Record<string, string[]>;
const PAIR: Topology = { [AGENT]: [L1], [TARGET]: [L1] };
const RING: Topology = {
	[AGENT]: [L1, L3],
	[MIDDLE]: [L1, L2],
	[TARGET]: [L2, L3],
};

function quickchr(...args: string[]): string {
	const r = Bun.spawnSync(["quickchr", ...args], { stderr: "pipe" });
	if (!r.success)
		throw new Error(
			`quickchr ${args.join(" ")}: ${r.stderr.toString()}${r.stdout.toString()}`,
		);
	return r.stdout.toString();
}

async function up(
	topology: Topology,
	versionOf: (name: string) => string,
): Promise<void> {
	const taken = liveMachines().filter((m) => m.name in topology);
	if (taken.length > 0)
		throw new Error(
			`lab: ${taken.map((m) => m.name).join(", ")} already exists; not adopting it`,
		);
	mkdirSync(CAPTURE_DIR, { recursive: true, mode: 0o700 });
	for (const link of new Set(Object.values(topology).flat()))
		quickchr("networks", "sockets", "create", link);
	for (const [name, links] of Object.entries(topology)) {
		const version = versionOf(name);
		quickchr(
			...["add", "--name", name, "--version", version, "--arch", "x86"],
			...["--add-network", "user"],
			...links.flatMap((link) => [
				"--add-network",
				`socket::${link},capture=on,capture-dir=${CAPTURE_DIR}`,
			]),
			...(version.startsWith("6.") ? [] : ["--secure-login"]),
		);
		const m = liveMachines().find((x) => x.name === name);
		if (!m) throw new Error(`lab: quickchr did not create ${name}`);
		saveMachines([
			...recordedMachines().filter((x) => x.name !== name),
			{ name, createdAt: m.createdAt },
		]);
		console.log(`created ${name} ${version} ${m.createdAt}`);
	}
	await Promise.all(
		Object.keys(topology).map(async (name) => {
			const p = Bun.spawn(["quickchr", "start", name], { stderr: "pipe" });
			if ((await p.exited) !== 0)
				throw new Error(
					`quickchr start ${name}: ${await new Response(p.stderr).text()}`,
				);
			console.log(`started ${name}`);
		}),
	);
}

function check(): void {
	const [recorded, live] = [recordedMachines(), liveMachines()];
	if (recorded.length === 0) console.log("no recorded machines");
	for (const { name } of recorded) {
		const m = requireOwned(name, recorded, live);
		console.log(
			`${name}: owned, ${m.status}, ${m.version}, ether2 ${m.networks[1]?.mac}, ${JSON.stringify(m.captures ?? {})}`,
		);
	}
}

function down(): void {
	const [recorded, live] = [recordedMachines(), liveMachines()];
	for (const { name } of recorded) {
		requireOwned(name, recorded, live);
		quickchr("remove", name);
		saveMachines(recordedMachines().filter((x) => x.name !== name));
		console.log(`removed ${name}`);
	}
	const sockets = JSON.parse(
		quickchr("networks", "sockets", "--json"),
	) as Array<{ name: string }>;
	for (const { name } of sockets)
		if ([L1, L2, L3].includes(name))
			quickchr("networks", "sockets", "remove", name);
}

if (import.meta.main) {
	const [cmd, ...rest] = process.argv.slice(2);
	const option = (name: string, fallback: string) => {
		const i = rest.indexOf(name);
		return i < 0 ? fallback : (rest[i + 1] ?? fallback);
	};
	const version = option("--version", "7.25.3");
	if (cmd === "up")
		await up(rest.includes("--ring") ? RING : PAIR, (name) =>
			name === TARGET ? option("--target-version", version) : version,
		);
	else if (cmd === "check") check();
	else if (cmd === "down") down();
	else {
		console.error(
			"usage: lab.ts up [--ring] [--version V] [--target-version V] | check | down",
		);
		process.exit(2);
	}
}
