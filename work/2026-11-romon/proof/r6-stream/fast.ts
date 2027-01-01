/**
 * How soon the target gave up in the part `fast`, from its own capture: for
 * each stream that the node stopped acknowledging, from the first send of the
 * segment it waited for to the last data of the target.
 *
 *   bun fast.ts <target pcap>
 *
 * Writes control-fast-captures.json.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { parsePcap } from "../../harness/pcap.ts";

const [CONNECT, DATA, ACK, CLOSE, RESET] = [0, 2, 3, 4, 5];
const file = process.argv[2] ?? "";
interface Seen {
	t: number;
	target: boolean;
	b: Buffer;
}
/** Each stream by its ends and first number, and the one that a pair of ends has now. */
const streams = new Map<string, Seen[]>();
const now = new Map<string, Seen[]>();
for (const f of parsePcap(readFileSync(file)).frames) {
	const b = Buffer.from(f.bytes);
	if (b.readUInt16BE(12) !== 0x88bf || b[14] !== 3 || b.length < 84) continue;
	const [from, to] = [b.readUInt16BE(70), b.readUInt16BE(72)];
	if (from !== 3 && to !== 3) continue;
	const ids = [b.toString("hex", 42, 48), b.toString("hex", 48, 54)];
	const ends = `${ids.sort().join()} ${Math.max(from, to)}`;
	if (b[74] === CONNECT) {
		const stream = `${ends} ${b.readUInt32BE(76)}`;
		now.set(ends, streams.get(stream) ?? []);
		streams.set(stream, now.get(ends) ?? []);
	}
	now.get(ends)?.push({ t: f.t, target: from === 3, b });
}
const rows: unknown[] = [];
for (const all of streams.values()) {
	const data = all.filter((s) => s.target && s.b[74] === DATA);
	const end = all.find((s) => s.target && s.b[74] === RESET);
	const acks = all.filter((s) => !s.target && [DATA, ACK].includes(s.b[74] ?? -1));
	const last = acks.filter((s) => !end || s.t < end.t - 1).at(-1);
	// Only long output that ended in a reset and had no close before it.
	const closed = all.some((s) => s.b[74] === CLOSE && s.t < (end?.t ?? 0) - 0.5);
	if (!end || !last || closed || data.length < 20) continue;
	const next = last.b.readUInt32BE(80);
	const waited = data.filter((s) => s.b.readUInt32BE(76) === next);
	const before = (next - (all.find((s) => s.target)?.b.readUInt32BE(76) ?? 0)) >>> 0;
	// The greeting alone is not output.
	if (!waited[0] || before < 1000) continue;
	rows.push({
		"bytes acknowledged before": before,
		"sends seen of the segment waited for": waited.length,
		"ms from its first send to the last data of the target": Math.round(
			((data.at(-1)?.t ?? 0) - waited[0].t) * 1000,
		),
		"ms from its first send to our next ack, and its reset": Math.round((end.t - waited[0].t) * 1000),
	});
}
writeFileSync(
	join(import.meta.dir, "control-fast-captures.json"),
	`${JSON.stringify({ capture: basename(file), streams: rows }, null, "\t")}\n`,
);
console.log(JSON.stringify(rows, null, 1));
