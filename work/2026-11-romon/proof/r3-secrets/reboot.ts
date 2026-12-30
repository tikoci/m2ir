/**
 * R3, step 5: restart the target while both routers use S1, and see how its
 * counter catches up and whether it still knows an old frame. Then clear the
 * secrets. 1r and 2w. Run after inject.ts, which leaves S1 set.
 *
 *   bun reboot.ts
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
	SECRETS,
	send,
	setSecret,
	size,
	target,
	to,
	typeOf,
	until,
} from "./lab-r3.ts";

// New for each run: a router remembers the last sequence of every MAC.
const OURS = `02:99:99:${mac(randomBytes(2))}:03`;
const { ours } = await copyOfDiscovery(OURS);
const old = seal(ours, 4000n, SECRETS.S1);
/** What the target sends our MAC for one frame. */
async function answer(frame: Buffer) {
	const offset = size(agent);
	send(target, [frame]);
	await Bun.sleep(1250);
	return framesSince(agent, offset)
		.filter((f) => from(f) === target.nic && to(f) === OURS)
		.map((f) => ({
			type: typeOf(f),
			...(typeOf(f) === 4
				? { lastAccepted: Buffer.from(f.bytes).readBigUInt64BE(42).toString() }
				: {}),
		}));
}
const beforeReboot = {
	"valid, 4000": await answer(old),
	"valid, 5000": await answer(seal(ours, 5000n, SECRETS.S1)),
	"the 4000 frame again": await answer(old),
};
console.log(JSON.stringify(beforeReboot));

const offset = size(agent);
const lastBefore = framesSince(agent, 24)
	.filter((f) => from(f) === target.nic)
	.at(-1);
await target.rest
	.rest("POST", "/system/reboot", {})
	.catch((e: Error) => console.log("reboot request:", e.name));
// Back when the target sends a lower sequence than its last one before.
const sequence = (b: Uint8Array) => readAuth(b, SECRETS).sequence;
const high = lastBefore ? sequence(lastBefore.bytes) : 0n;
const backMs = await until(
	() =>
		framesSince(agent, offset).some(
			(f) =>
				from(f) === target.nic &&
				readAuth(f.bytes, SECRETS).key === "S1" &&
				sequence(f.bytes) < high,
		),
	55_000,
);
if (backMs === null) throw new Error("reboot: the target did not come back");
await Bun.sleep(1500);
const afterReboot = { "the 4000 frame again": await answer(old) };
console.log(JSON.stringify(afterReboot));
await Bun.sleep(8000);
const after = framesSince(agent, offset);
const t0 = after[0]?.t ?? 0;
const kept = after
	.filter((f) => [4, 5].includes(typeOf(f)) || from(f) === target.nic)
	.filter((f) => from(f) !== OURS && to(f) !== OURS)
	.map((f) => ({
		s: Math.round((f.t - t0) * 100) / 100,
		from: from(f) === agent.nic ? "agent" : "target",
		type: typeOf(f),
		sequence: readAuth(f.bytes, SECRETS).sequence.toString(),
		...(typeOf(f) === 4
			? { lastAccepted: Buffer.from(f.bytes).readBigUInt64BE(42).toString() }
			: {}),
	}));
let uptime: unknown;
// REST may need a moment longer than RoMON.
for (let i = 0; uptime === undefined && i < 40; i++)
	uptime = await target.rest
		.rest("GET", "/system/resource")
		.then((r) => (r as { uptime: string }).uptime)
		.catch(() => Bun.sleep(500).then(() => undefined));
const writes = await setSecret("");
const out = {
	reboots: 1,
	writes,
	backMs,
	"target's uptime at the end": uptime,
	"target's last sequence before": lastBefore
		? readAuth(lastBefore.bytes, SECRETS).sequence.toString()
		: null,
	beforeReboot,
	afterReboot,
	frames: kept,
};
writeFileSync(
	join(import.meta.dir, "control-reboot.json"),
	`${JSON.stringify(out, null, "\t")}\n`,
);
for (const k of kept) console.log(JSON.stringify(k));
console.log(`1r, ${writes}w, back after ${backMs} ms`);
