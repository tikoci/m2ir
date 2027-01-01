// cspell:ignore axo
/** What inject.ts and reboot.ts share: both routers on one secret, and the
 * capture read from an offset. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { readAuth } from "../../harness/auth.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret } from "../../harness/lab-secrets.ts";
import { Router } from "../../harness/lab-setup.ts";
import { isRomon } from "../../harness/overlay.ts";
import { framesFrom, type PcapFrame, pcapEnd } from "../../harness/pcap.ts";

export const SECRETS = { S1: labSecret("romon-s1"), S2: labSecret("romon-s2") };
export const mac = (b: Uint8Array) =>
	[...b].map((x) => x.toString(16).padStart(2, "0")).join(":");
export const macBytes = (s: string) =>
	Buffer.from(s.replaceAll(":", ""), "hex");

export const machine = (name: string) => {
	const m = requireOwned(name, recordedMachines(), liveMachines());
	return {
		name,
		rest: new Router(name),
		pcap: m.captures?.["ether2"] ?? "",
		nic: (m.networks[1]?.mac ?? "").toLowerCase(),
	};
};
export const agent = machine(AGENT);
export const target = machine(TARGET);

/** A checkpoint for framesSince. */
export const size = (m: typeof agent) => pcapEnd(readFileSync(m.pcap));
export function framesSince(m: typeof agent, offset: number): PcapFrame[] {
	return framesFrom(readFileSync(m.pcap), offset).filter((f) =>
		isRomon(f.bytes),
	);
}
export const typeOf = (f: PcapFrame) => f.bytes[14] ?? 0;
export const from = (f: PcapFrame) => mac(f.bytes.subarray(6, 12));
export const to = (f: PcapFrame) => mac(f.bytes.subarray(0, 6));

export type Machine = typeof agent;

/** The path of a VM's own socket, from its QEMU command line. */
function socketOf(m: Machine): string {
	const ps = Bun.spawnSync(["ps", "-axo", "command"]).stdout.toString();
	const line = ps.split("\n").find((l) => l.includes(`file=${m.pcap}`));
	const path = line?.match(/local\.path=([^,\s]+)/)?.[1];
	if (!path) throw new Error(`inject: no socket for ${m.name}`);
	return path;
}
const sockets = { [agent.name]: socketOf(agent), [target.name]: socketOf(target) };
export function send(m: Machine, frames: Buffer[], pauseMs = 0): void {
	const r = Bun.spawnSync(
		[
			"python3",
			"-I",
			join(import.meta.dir, "../../harness/inject.py"),
			sockets[m.name] ?? "",
			String(pauseMs),
		],
		{ stdin: Buffer.from(frames.map((f) => f.toString("hex")).join("\n")) },
	);
	if (!r.success) throw new Error(`inject: ${r.stderr.toString()}`);
}

export async function setSecret(value: string): Promise<number> {
	for (const m of [agent, target]) {
		requireOwned(m.name, recordedMachines(), liveMachines());
		await m.rest.rest("POST", "/tool/romon/set", { secrets: value });
	}
	return 2;
}
/** Wait until a condition on the capture holds; the ms it took, or null. */
export async function until(
	check: () => boolean,
	maxMs: number,
): Promise<number | null> {
	const t0 = performance.now();
	while (!check()) {
		if (performance.now() - t0 > maxMs) return null;
		await Bun.sleep(50);
	}
	return Math.round(performance.now() - t0);
}

/** Wait until each router has sent two hellos hashed with S1. */
export async function settled(m: Machine, offset: number): Promise<void> {
	const ms = await until(() => {
		const count = new Map<string, number>();
		for (const f of framesSince(m, offset))
			if (typeOf(f) === 5 && readAuth(f.bytes, SECRETS).key === "S1")
				count.set(from(f), (count.get(from(f)) ?? 0) + 1);
		return count.size === 2 && [...count.values()].every((n) => n >= 2);
	}, 16_000);
	if (ms === null) throw new Error("lab-r3: the routers did not settle on S1");
}

/** A discovery the agent sent, and a copy with another MAC in its place. */
export async function copyOfDiscovery(
	ours: string,
): Promise<{ real: PcapFrame; ours: Buffer }> {
	await settled(target, size(target));
	const offset = size(target);
	await agent.rest.rest("POST", "/tool/romon/discover", { duration: "1s" });
	await Bun.sleep(200);
	const real = framesSince(target, offset).find(
		(f) => typeOf(f) === 1 && from(f) === agent.nic,
	);
	if (!real) throw new Error("lab-r3: no discovery from the agent to copy");
	const copy = Buffer.from(real.bytes);
	const old = macBytes(agent.nic);
	for (let i = copy.indexOf(old); i >= 0; i = copy.indexOf(old))
		macBytes(ours).copy(copy, i);
	return { real, ours: copy };
}
