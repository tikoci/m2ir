/**
 * R3, step 3, offline: every type 5 frame of the agent's running capture, in
 * runs of the same sender and secret, with the gap between them.
 *
 *   bun hellos.ts
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { readAuth } from "../../harness/auth.ts";
import { AGENT } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret } from "../../harness/lab-secrets.ts";
import { isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const SECRETS = {
	S1: labSecret("romon-s1"),
	S2: labSecret("romon-s2"),
	LONG: labSecret("romon-long"),
	// Set for a moment while looking for the way to write an empty entry.
	"made-up value": "aaaa",
};
const HELLO = 5;
const m = requireOwned(AGENT, recordedMachines(), liveMachines());
const nic = (m.networks[1]?.mac ?? "").replaceAll(":", "").toLowerCase();
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const frames = parsePcap(readFileSync(m.captures?.["ether2"] ?? "")).frames.filter(
	(f) => isRomon(f.bytes),
);
const t0 = frames[0]?.t ?? 0;
const hellos = frames.filter((f) => f.bytes[14] === HELLO);
const firstHashed = frames.find((f) => readAuth(f.bytes, SECRETS).hashed);

/** Every hashed frame of the whole capture, by the secret that fits. */
const hashedBy: Record<string, number> = {};
for (const f of frames) {
	const a = readAuth(f.bytes, SECRETS);
	const k = `type ${f.bytes[14]}, ${a.hashed ? a.key : a.key === "zero" ? "not hashed" : `not hashed, digest ${a.key}`}`;
	hashedBy[k] = (hashedBy[k] ?? 0) + 1;
}

interface Run {
	sender: string;
	key: string;
	fromS: number;
	count: number;
	gaps: number[];
}
const round = (s: number) => Math.round(s * 100) / 100;
const runs: Run[] = [];
const last = new Map<string, { run: Run; t: number }>();
for (const f of hellos) {
	const sender = hex(f.bytes.subarray(6, 12)) === nic ? "agent" : "target";
	const { key } = readAuth(f.bytes, SECRETS);
	const l = last.get(sender);
	let run = l?.run;
	if (!run || run.key !== key) {
		run = { sender, key, fromS: round(f.t - t0), count: 0, gaps: [] };
		runs.push(run);
	} else if (l) run.gaps.push(round(f.t - l.t));
	run.count++;
	last.set(sender, { run, t: f.t });
}
const bodies = hellos.map((f) => hex(f.bytes.subarray(42, 58)));
writeFileSync(
	join(import.meta.dir, "control-hellos.json"),
	`${JSON.stringify(
		{
			capture: {
				romonFrames: frames.length,
				seconds: round((frames.at(-1)?.t ?? 0) - t0),
				firstHashedAtS: firstHashed ? round(firstHashed.t - t0) : null,
				firstHelloAtS: hellos[0] ? round(hellos[0].t - t0) : null,
			},
			frames: hashedBy,
			hellos: hellos.length,
			distinctBodies: new Set(bodies).size,
			lengths: [...new Set(hellos.map((f) => f.bytes.length))],
			destinations: [
				...new Set(hellos.map((f) => hex(f.bytes.subarray(0, 6)))),
			],
			runs,
		},
		null,
		"\t",
	)}\n`,
);
const gaps = runs.flatMap((r) => r.gaps);
console.log(
	`${hellos.length} hellos, ${new Set(bodies).size} bodies, gaps ${Math.min(...gaps)} to ${Math.max(...gaps)}, first hashed ${firstHashed && round(firstHashed.t - t0)}, first hello ${hellos[0] && round(hellos[0].t - t0)}`,
);
