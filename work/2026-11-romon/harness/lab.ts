/**
 * The two-router RoMON lab (plan, Lab shape). First run in L0.
 *
 *   bun lab.ts up [--version 7.25.3] [--target-version 7.25.3]
 *   bun lab.ts check          ownership, state and capture files
 *   bun lab.ts down           remove this track's machines and the link
 *
 * Topology: each router has a `user` NIC (ether1, management) and one end of
 * a socket link (ether2). User NICs share no L2, so RoMON can reach the target
 * only over the link. Both ends record a pcap. Captures and credentials stay
 * in lab-secrets.ts LAB_DIR, outside the repo.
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

export const AGENT = "romon-agent";
export const TARGET = "romon-target";
const LINK = "romon-l1";

function quickchr(...args: string[]): string {
	const r = Bun.spawnSync(["quickchr", ...args], { stderr: "pipe" });
	if (!r.success)
		throw new Error(
			`quickchr ${args.join(" ")}: ${r.stderr.toString()}${r.stdout.toString()}`,
		);
	return r.stdout.toString();
}

async function up(versions: Record<string, string>): Promise<void> {
	const taken = liveMachines().filter((m) => m.name in versions);
	if (taken.length > 0)
		throw new Error(
			`lab: ${taken.map((m) => m.name).join(", ")} already exists; not adopting it`,
		);
	mkdirSync(CAPTURE_DIR, { recursive: true, mode: 0o700 });
	quickchr("networks", "sockets", "create", LINK);
	for (const [name, version] of Object.entries(versions)) {
		quickchr(
			...["add", "--name", name, "--version", version, "--arch", "x86"],
			...["--add-network", "user"],
			"--add-network",
			`socket::${LINK},capture=on,capture-dir=${CAPTURE_DIR}`,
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
		Object.keys(versions).map(async (name) => {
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
	quickchr("networks", "sockets", "remove", LINK);
}

if (import.meta.main) {
	const [cmd, ...rest] = process.argv.slice(2);
	const option = (name: string, fallback: string) => {
		const i = rest.indexOf(name);
		return i < 0 ? fallback : (rest[i + 1] ?? fallback);
	};
	const version = option("--version", "7.25.3");
	if (cmd === "up")
		await up({
			[AGENT]: version,
			[TARGET]: option("--target-version", version),
		});
	else if (cmd === "check") check();
	else if (cmd === "down") down();
	else {
		console.error(
			"usage: lab.ts up [--version V] [--target-version V] | check | down",
		);
		process.exit(2);
	}
}
