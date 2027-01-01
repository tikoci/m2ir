/**
 * What was missing when a target answered an ack with a reset under fast output
 * (W5, S1), in the raw captures of those legs: the segment the agent still
 * waited for, what had arrived without the agent's last ack naming it, and the
 * segment that was sent most often. The target's capture misses some sends, so
 * they are at least that many.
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
		const first = most[0] as Segment;
		const t0 = all[0]?.t ?? 0;
		const agents = atAgent.get(id) ?? [];
		const answers = agents.filter((s) => !s.target && s.type === ACK && s.t < end.t + 1);
		const next = answers.reduce((a, b) => (ahead(b.ack, a.ack) > 0 ? b : a)).ack;
		const came = (seq: number) =>
			agents.filter((s) => s.target && s.type === DATA && s.seq === seq).length;
		const named = answers.filter((s) => s.ranges.length > 0).at(-1);
		// The same ack as the target got it: before the reset, and how late.
		const last = data.at(-1)?.t ?? 0;
		const taken = all
			.filter((s) => !s.target && s.t < end.t && s.ranges.length > 0)
			.at(-1);
		if (taken?.ack !== named?.ack || !Bun.deepEquals(taken?.ranges, named?.ranges))
			throw new Error(`${id}: the last ack with ranges differs at the two ends`);
		const names = (seq: number) =>
			(named?.ranges ?? []).some(([a, b]) => ahead(seq, a) >= 0 && ahead(b, seq) > 0);
		const unnamed = new Set(
			agents
				.filter(
					(s) =>
						s.target &&
						s.type === DATA &&
						s.t <= (named?.t ?? 0) &&
						ahead(s.seq, named?.ack ?? 0) > 0 &&
						!names(s.seq),
				)
				.map((s) => s.seq),
		);
		streams.push({
			port: Number(id.split(":")[0]),
			"reset, s after the open": +(end.t - t0).toFixed(2),
			"last data of the target, s before the reset": +(end.t - last).toFixed(2),
			"the segment the agent waited for": {
				"sent, at least": sends.get(next)?.length ?? 0,
				arrived: came(next),
			},
			"ranges in its last ack with any": named?.ranges.length ?? 0,
			"that ack, ms after the last data": taken
				? +((taken.t - last) * 1000).toFixed(1)
				: null,
			"segments that arrived and that ack did not name": unnamed.size,
			"the segment sent most often": {
				"sent, at least": most.length,
				arrived: came(first.seq),
			},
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
console.log(JSON.stringify(report));
