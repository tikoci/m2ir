// cspell:ignore SEQERR
/**
 * R3, offline: frames for the schema tests, from the target's raw capture.
 *
 *   bun auth-frames.ts
 *
 * Every type 4 a router sent, each with the header of the frame it answers,
 * and one hashed and one plain frame per type and sender. The digest and the
 * body of a hello are written as zeros; everything else is as captured. A
 * type 3 is only taken when it carries no payload.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { readAuth } from "../../harness/auth.ts";
import { CAPTURE_DIR, labSecret } from "../../harness/lab-secrets.ts";
import { isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const CAPTURE = "romon-target-ether2-20261230T002946Z.pcap";
const [DATA, SEQERR, HELLO] = [3, 4, 5];
const NO_PAYLOAD = 84;
const SENDERS: Record<string, string> = {
	"0246801e64e3": "agent",
	"0249e8472cdd": "target",
};
const SECRETS = {
	S1: labSecret("romon-s1"),
	S2: labSecret("romon-s2"),
	LONG: labSecret("romon-long"),
};
const mac = (b: Uint8Array, at: number) =>
	Buffer.from(b.subarray(at, at + 6)).toString("hex");
const blank = (b: Uint8Array) => {
	const c = Buffer.from(b);
	c.fill(0, 26, 42);
	if (c[14] === HELLO) c.fill(0, 42);
	return c.toString("hex");
};

const frames = parsePcap(
	readFileSync(join(CAPTURE_DIR, CAPTURE)),
).frames.filter((f) => isRomon(f.bytes));
const t0 = frames[0]?.t ?? 0;
const rows: object[] = [];
const seen = new Set<string>();
const last = new Map<string, Uint8Array>();
for (const { t, bytes } of frames) {
	const { key, hashed } = readAuth(bytes, SECRETS);
	const type = bytes[14];
	// A sender that is not a router is inject.ts.
	const sender = SENDERS[mac(bytes, 6)] ?? "ours";
	const row = {
		tMs: Math.round((t - t0) * 1000),
		sender,
		key,
		frameHex: blank(bytes),
	};
	const kind = `${type} ${sender} ${hashed}`;
	if (type === SEQERR) {
		const answered = last.get(mac(bytes, 0));
		if (!answered) throw new Error("a type 4 that answers nothing");
		rows.push({
			...row,
			answersHeaderHex: blank(answered).slice(0, 84),
			answersKey: readAuth(answered, SECRETS).key,
		});
	} else if (
		sender !== "ours" &&
		key !== "no known secret" &&
		!seen.has(kind) &&
		(type !== DATA || bytes.length === NO_PAYLOAD)
	) {
		seen.add(kind);
		rows.push(row);
	}
	last.set(mac(bytes, 6), bytes);
}
writeFileSync(
	join(import.meta.dir, "step-r3-auth-frames.jsonl"),
	rows.map((r) => `${JSON.stringify(r)}\n`).join(""),
);
console.log(basename(CAPTURE), rows.length, "frames");
