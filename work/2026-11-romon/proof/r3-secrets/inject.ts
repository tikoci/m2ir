// cspell:ignore seqerr
/**
 * R3, step 4: frames of our own, written to one router's end of the link with
 * a MAC that belongs to neither router. What comes back is read from that
 * router's capture. Leaves both routers on S1 for reboot.ts. 2w.
 *
 *   bun inject.ts
 */
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { readAuth, seal } from "../../harness/auth.ts";
import {
	agent,
	copyOfDiscovery,
	framesSince,
	from,
	mac,
	macBytes,
	SECRETS,
	send,
	setSecret,
	size,
	target,
	to,
	typeOf,
} from "./lab-r3.ts";

const SEQERR = 4;
// New for each run: a router remembers the last sequence of every MAC.
const RUN = mac(randomBytes(2));
const OURS = `02:99:99:${RUN}:01`;
const OTHER = `02:99:99:${RUN}:02`;
const { S1, S2 } = SECRETS;
const writes = await setSecret(S1);
const { real, ours } = await copyOfDiscovery(OURS);
const changed = (b: Buffer, at: number, bytes: Buffer) => {
	const c = Buffer.from(b);
	bytes.copy(c, at);
	return c;
};
const flip = (b: Buffer, at: number) =>
	changed(b, at, Buffer.from([(b[at] ?? 0) ^ 1]));
const good = (n: bigint) => seal(ours, n, S1);
const plain = Buffer.from(ours);
plain[15] = 0;
plain.fill(0, 18, 42);
const HIGH = 1n << 40n;

const CASES: Array<[string, Buffer[]]> = [
	["valid, 1000", [good(1000n)]],
	["the same bytes again", [good(1000n)]],
	["valid, 999", [good(999n)]],
	["1001, last byte changed after hashing", [flip(good(1001n), ours.length - 1)]],
	["1001, source MAC changed after hashing", [changed(good(1001n), 6, macBytes(OTHER))]],
	["1001, destination MAC changed after hashing", [changed(good(1001n), 0, macBytes(target.nic))]],
	["1001, flag cleared after hashing", [flip(good(1001n), 15)]],
	["1001, hashed with S2", [seal(ours, 1001n, S2)]],
	["not hashed at all", [plain]],
	["valid, 1001", [good(1001n)]],
	["valid, 2^40", [good(HIGH)]],
	["valid, 1002", [good(1002n)]],
	["valid, 1003 five times at once", Array(5).fill(good(1003n))],
	["a real frame of the agent, again", [Buffer.from(real.bytes)]],
];
const rows: unknown[] = [];
for (const [name, frames] of CASES) {
	const offset = size(target);
	send(target, frames);
	// A type 4 goes out at most once a second (static reading), so wait longer.
	await Bun.sleep(1250);
	const seen = framesSince(target, offset);
	const back = seen.filter(
		(f) => from(f) === target.nic && [OURS, OTHER].includes(to(f)),
	);
	const toAgent = seen.filter(
		(f) => from(f) === target.nic && typeOf(f) === SEQERR && to(f) === agent.nic,
	);
	const row = {
		sent: name,
		arrived: seen.filter((f) => frames.some((x) => x.equals(Buffer.from(f.bytes)))).length,
		answers: [...back, ...toAgent].map((f) => ({
			type: typeOf(f),
			to: to(f) === agent.nic ? "agent" : to(f) === OURS ? "ours" : "other",
			bytes: f.bytes.length,
			key: readAuth(f.bytes, SECRETS).key,
			...(typeOf(f) === SEQERR
				? { lastAccepted: Buffer.from(f.bytes).readBigUInt64BE(42).toString() }
				: {}),
		})),
	};
	rows.push(row);
	console.log(name, `arrived=${row.arrived}`, JSON.stringify(row.answers));
}

// What a type 4 does to the router that gets it: the agent's own counter.
const seqErr = (last: bigint) => {
	const b = Buffer.alloc(50);
	macBytes(agent.nic).copy(b, 0);
	macBytes(OURS).copy(b, 6);
	b.writeUInt16BE(0x88bf, 12);
	b[14] = SEQERR;
	b.writeUInt16BE(b.length, 16);
	b.writeBigUInt64BE(last, 42);
	return b;
};
const counterOf = (offset: number) => {
	const own = framesSince(agent, offset).filter((f) => from(f) === agent.nic);
	return own.at(-1)
		? readAuth(own.at(-1)?.bytes ?? ours, SECRETS).sequence.toString()
		: null;
};
const start = BigInt(counterOf(24) ?? 0);
const far = start + 1_000_000n;
const RAISED: Array<[string, Buffer]> = [
	["type 4, not hashed, last far ahead", seqErr(far)],
	["type 4, hashed with S2, last far ahead", seal(seqErr(far), 1n, S2)],
	["type 4, hashed with S1, last far ahead", seal(seqErr(far), 1n, S1)],
	["type 4, hashed with S1, last 10", seal(seqErr(10n), 2n, S1)],
];
const counters: unknown[] = [];
for (const [name, frame] of RAISED) {
	send(agent, [frame]);
	const offset = size(agent);
	await agent.rest.rest("POST", "/tool/romon/discover", { duration: "1s" });
	await Bun.sleep(200);
	const row = { sent: name, "agent's next sequences reach": counterOf(offset) };
	counters.push(row);
	console.log(JSON.stringify(row));
}
writeFileSync(
	join(import.meta.dir, "control-inject.json"),
	`${JSON.stringify({ writes, cases: rows, start: `${start}`, far: `${far}`, counters }, null, "\t")}\n`,
);
console.log(`${writes}w`);
