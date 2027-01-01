/**
 * Why a target answered an ack with a reset under fast output (W5, S1): in the
 * raw captures of those legs, the segment that was sent most often in each
 * stream that ended so, and where it was past the agent's acknowledged byte.
 *
 *   bun floods.ts <agent pcap> <target pcap> [<agent pcap> <target pcap> ...]
 *
 * Writes control-floods.json.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const [CONNECT, DATA, ACK, RESET] = [0, 2, 3, 5];
interface Segment {
	t: number;
	target: boolean;
	key: string;
	type: number;
	seq: number;
	ack: number;
	n: number;
	/** The ranges of an ack. */
	ranges: Array<[number, number]>;
}
const read = (file: string): Segment[] =>
	parsePcap(readFileSync(file)).frames.flatMap((f) => {
		const b = Buffer.from(f.bytes);
		if (!isRomon(f.bytes) || b[14] !== 3 || b.length < 84) return [];
		const [from, to] = [b.readUInt16BE(70), b.readUInt16BE(72)];
		const target = from === 3 || from === 4;
		const n = b.readUInt16BE(16) - 84;
		return [
			{
				t: f.t,
				target,
				key: target ? `${from}:${to}` : `${to}:${from}`,
				type: b[74] ?? -1,
				seq: b.readUInt32BE(76),
				ack: b.readUInt32BE(80),
				n,
				ranges: Array.from({ length: b[74] === ACK ? Math.floor(n / 8) : 0 }, (_, i) => [
					b.readUInt32BE(84 + i * 8),
					b.readUInt32BE(88 + i * 8),
				]),
			},
		];
	});
function split(all: Segment[]): Map<string, Segment[]> {
	const out = new Map<string, Segment[]>();
	const now = new Map<string, string>();
	for (const s of all) {
		if (s.type === CONNECT) now.set(s.key, `${s.key}:${s.seq}`);
		const id = now.get(s.key);
		if (id) out.set(id, out.get(id) ?? []).get(id)?.push(s);
	}
	return out;
}
const ahead = (a: number, b: number) => (a - b) | 0;
const files = process.argv.slice(2);
const report: unknown[] = [];
for (let i = 0; i + 1 < files.length; i += 2) {
	const [agentFile, targetFile] = [files[i] ?? "", files[i + 1] ?? ""];
	const atAgent = split(read(agentFile));
	let [acks, atNext] = [0, 0];
	const streams: unknown[] = [];
	for (const [id, all] of split(read(targetFile))) {
		for (const s of all)
			if (!s.target && s.ranges.length > 0) {
				acks++;
				if (s.ranges[0]?.[0] === s.ack) atNext++;
			}
		const end = all.find((s) => s.target && s.type === RESET);
		const data = all.filter((s) => s.target && s.type === DATA);
		if (!end || data.length < 50) continue;
		const sends = Map.groupBy(data, (s) => s.seq);
		const most = [...sends.values()].reduce((a, b) => (b.length > a.length ? b : a));
		const [first, last] = [most[0] as Segment, most.at(-1) as Segment];
		const arrived = (atAgent.get(id) ?? []).filter(
			(s) => s.target && s.type === DATA && s.seq === first.seq,
		);
		const before = (t: number) =>
			all.filter((s) => !s.target && s.type === ACK && s.t <= t).at(-1)?.ack ?? 0;
		const t0 = all[0]?.t ?? 0;
		// Every ack the agent sent from the time the segment first got there.
		const since = (atAgent.get(id) ?? []).filter(
			(s) => !s.target && s.type === ACK && s.t > (arrived[0]?.t ?? Infinity) + 0.005 && s.t < end.t,
		);
		const naming = since.filter(
			(s) =>
				ahead(s.ack, first.seq) > 0 ||
				s.ranges.some(([a, b]) => ahead(first.seq, a) >= 0 && ahead(b, first.seq) > 0),
		);
		const fullBefore = since.filter(
			(s) => s.ranges.length === 8 && ahead(first.seq, s.ranges[7]?.[1] ?? 0) >= 0,
		);
		streams.push({
			port: Number(id.split(":")[0]),
			"reset, s after the open": +(end.t - t0).toFixed(2),
			"most sends of one segment": most.length,
			"s from its first to its last": +(last.t - first.t).toFixed(2),
			"last data of the target, s before the reset": +(end.t - (data.at(-1)?.t ?? 0)).toFixed(2),
			"times it reached the agent": arrived.length,
			"the agent's acks after it got there": since.length,
			"of these, name or pass it": naming.length,
			"of these, have 8 ranges that all end before it": fullBefore.length,
			"bytes past the acknowledged one, at its first and last": [first, last].map((s) =>
				ahead(s.seq, before(s.t)),
			),
			"the agent's acknowledged byte moved after its last, by": ahead(before(end.t), before(last.t)),
		});
	}
	report.push({
		captures: [basename(agentFile), basename(targetFile)],
		"acks with ranges": acks,
		"of these, with a range from the next byte on": atNext,
		"streams that ended in a reset": streams,
	});
}
writeFileSync(
	join(import.meta.dir, "control-floods.json"),
	`${JSON.stringify(report, null, "\t")}\n`,
);
for (const r of report as Array<Record<string, Array<Record<string, unknown>>>>)
	for (const s of r["streams that ended in a reset"] ?? [])
		console.log(Object.values(s).map((v) => JSON.stringify(v)).join("\t"));
