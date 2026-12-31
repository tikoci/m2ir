/**
 * What the captures of W5 show about the streams under the terminals: how the
 * links of the flood ended, what a bare ack carries, and segments sent again.
 *
 *   bun streams.ts <agent pcap> <target pcap>
 *
 * Writes control-streams.json, and step-w5-streams.jsonl with a few whole
 * frames, their data written as 00 after the second byte unless it is an ack.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const [agentPcap, targetPcap] = process.argv.slice(2);
if (!agentPcap || !targetPcap)
	throw new Error("usage: streams.ts <agent pcap> <target pcap>");
const [CONNECT, DATA, ACK, CLOSE, RESET] = [0, 2, 3, 4, 5];
const [PORTS, SEGMENT, HEAD] = [70, 74, 84];
const WINBOX = 4;

interface Segment {
	t: number;
	frame: Buffer;
	/** From the target's end, whose port is WINBOX. */
	target: boolean;
	port: number;
	type: number;
	seq: number;
	ack: number;
	data: Buffer;
}
const read = (file: string): Segment[] =>
	parsePcap(readFileSync(file)).frames.flatMap((f) => {
		const b = Buffer.from(f.bytes);
		if (!isRomon(f.bytes) || b[14] !== 3 || b.length < HEAD) return [];
		const [from, to] = [b.readUInt16BE(PORTS), b.readUInt16BE(PORTS + 2)];
		return [
			{
				t: f.t,
				frame: b,
				target: from === WINBOX,
				port: from === WINBOX ? to : from,
				type: b[SEGMENT] ?? -1,
				seq: b.readUInt32BE(SEGMENT + 2),
				ack: b.readUInt32BE(SEGMENT + 6),
				data: b.subarray(HEAD),
			},
		];
	});
/**
 * Streams in the order they opened. A port can come twice, and a connect with
 * the same first number is the same one sent again.
 */
function streams(all: Segment[]): Segment[][] {
	const out: Segment[][] = [];
	const open = new Map<number, Segment[]>();
	for (const s of all) {
		if (s.type === CONNECT && open.get(s.port)?.[0]?.seq !== s.seq) {
			const fresh: Segment[] = [];
			open.set(s.port, fresh);
			out.push(fresh);
		}
		open.get(s.port)?.push(s);
	}
	return out;
}
const [atAgent, atTarget] = [read(agentPcap), read(targetPcap)].map(streams) as [
	Segment[][],
	Segment[][],
];
const ahead = (a: number, b: number) => (a - b) | 0;

// ── what an ack carries ───────────────────────────────────────────────────
// The agent's acks, against what had arrived at the agent by then: the runs of
// data past the acknowledged byte. An ack can be made just before the frame
// that the capture has right before it, so an older state counts for 5 ms after
// the next one took its place.
const LATE = 0.005;
const acks = { "without ranges": 0, "with ranges": 0 };
const shape = { "not a multiple of 8": 0, "most ranges": 0 };
const match = { "the runs that had arrived": 0, "part of them": 0, neither: 0 };
type Run = [number, number];
const picked: Segment[] = [];
for (const all of atAgent) {
	let runs: Run[] = [];
	/** Older states, and when the next one took the place of each. */
	let older: Array<{ until: number; runs: Run[] }> = [];
	for (const s of all) {
		if (s.target && s.type === DATA && s.data.length > 0) {
			const next: Run = [s.seq, (s.seq + s.data.length) >>> 0];
			const merged: Run[] = [];
			for (const r of [...runs, next].sort((a, b) => ahead(a[0], b[0]))) {
				const last = merged.at(-1);
				if (last && ahead(r[0], last[1]) <= 0) {
					if (ahead(r[1], last[1]) > 0) last[1] = r[1];
				} else merged.push([...r]);
			}
			older.push({ until: s.t, runs });
			runs = merged;
		}
		if (s.target || s.type !== ACK) continue;
		if (s.data.length === 0) {
			acks["without ranges"]++;
			continue;
		}
		acks["with ranges"]++;
		if (s.data.length % 8) {
			shape["not a multiple of 8"]++;
			continue;
		}
		const ranges: Run[] = [];
		for (let i = 0; i < s.data.length; i += 8)
			ranges.push([s.data.readUInt32BE(i), s.data.readUInt32BE(i + 4)]);
		shape["most ranges"] = Math.max(shape["most ranges"], ranges.length);
		const past = (state: Run[]) =>
			state.filter((r) => ahead(r[0], s.ack) > 0).map((r) => r.join());
		const said = ranges.map((r) => r.join()).sort();
		older = older.filter((o) => s.t - o.until < LATE);
		const known = [runs, ...older.map((o) => o.runs)].map(past);
		if (known.some((k) => k.sort().join(" ") === said.join(" ")))
			match["the runs that had arrived"]++;
		else if (known.some((k) => said.every((r) => k.includes(r))))
			match["part of them"]++;
		else match.neither++;
		if (picked.length < 3 && ranges.length === picked.length + 1) picked.push(s);
	}
}

// ── segments sent again ───────────────────────────────────────────────────
const again: number[] = [];
let unacknowledged = 0;
let longest = 0;
for (const all of atTarget) {
	const sent = new Map<number, number>();
	let [high, acked] = [null, null] as Array<number | null>;
	for (const s of all) {
		if (s.target && s.type === DATA && s.data.length > 0) {
			longest = Math.max(longest, s.data.length);
			const t = sent.get(s.seq);
			if (t === undefined) sent.set(s.seq, s.t);
			else if (t > 0) {
				again.push((s.t - t) * 1000);
				sent.set(s.seq, -1);
			}
			const end = (s.seq + s.data.length) >>> 0;
			if (high === null || high === undefined || ahead(end, high) > 0) high = end;
		}
		// Data carries an acknowledgement too; a close has another number there.
		if (!s.target && (s.type === ACK || s.type === DATA))
			if (typeof acked !== "number" || ahead(s.ack, acked) > 0) acked = s.ack;
		if (typeof high === "number" && typeof acked === "number")
			unacknowledged = Math.max(unacknowledged, ahead(high, acked));
	}
}
const within = (from: number, to: number) =>
	again.filter((ms) => ms >= from && ms < to).length;

// ── how the links of the flood ended ──────────────────────────────────────
interface Control {
	cases: Array<{ case: string; runs: Json[] }>;
}
type Json = Record<string, unknown>;
const control = JSON.parse(
	readFileSync(join(import.meta.dir, "control-flood.json"), "utf8"),
) as Control;
const relayedCases = control.cases.filter((c) => c.case.startsWith("relayed"));
// Its 40 links are the first ones after this moment, one per run, the cases in
// the order of the file.
const T0 = Date.parse("2026-12-31T17:46:23Z") / 1000;
const flood = atTarget
	.filter((s) => (s[0]?.t ?? 0) >= T0)
	.slice(0, relayedCases.length * 4);
const ends = flood.map((all, i) => {
	const c = relayedCases[i % relayedCases.length];
	const end = all.find((s) => s.type === CLOSE || s.type === RESET);
	const t0 = all[0]?.t ?? 0;
	const last = all
		.filter((s) => s.target && s.type === DATA && s.t <= (end?.t ?? 0))
		.at(-1);
	const run = c?.runs[Math.floor(i / relayedCases.length)] ?? {};
	const tries = new Map<number, number>();
	for (const s of all)
		if (s.target && s.type === DATA)
			tries.set(s.seq, (tries.get(s.seq) ?? 0) + 1);
	/** For a reset: the segment at the byte that the ack it answers asks for. */
	const waiting = all.filter(
		(s) =>
			end?.type === RESET &&
			s.target &&
			s.type === DATA &&
			s.data.length > 0 &&
			ahead(end.ack, s.seq) >= 0 &&
			ahead((s.seq + s.data.length) >>> 0, end.ack) > 0,
	);
	return {
		case: c?.case,
		run: Math.floor(i / relayedCases.length),
		"the script saw it end":
			run["link ended after, ms"] !== null ||
			JSON.stringify(run).includes('"link ended"'),
		"end after, s": Number(((end?.t ?? 0) - t0).toFixed(3)),
		by: `${end?.type === RESET ? "reset" : "close"} from the ${end?.target ? "target" : "agent"}`,
		"last data of the target before it, ms": Number(
			(((end?.t ?? 0) - (last?.t ?? 0)) * 1000).toFixed(1),
		),
		"most sends of any segment": Math.max(...tries.values()),
		...(waiting.length > 0
			? {
					"the segment not acknowledged at the reset": {
						sends: waiting.length,
						"last before it, ms": Math.round(
							((end?.t ?? 0) - (waiting.at(-1)?.t ?? 0)) * 1000,
						),
					},
				}
			: {}),
	};
});

const spread = (values: number[]) => [Math.min(...values), Math.max(...values)];
writeFileSync(
	join(import.meta.dir, "control-streams.json"),
	`${JSON.stringify(
		{
			captures: [agentPcap, targetPcap].map((f) => basename(f)),
			"bare acks of the agent": { ...acks, ...shape, "ranges are": match },
			"data of the target": {
				"longest segment": longest,
				"most bytes sent past the acknowledged one": unacknowledged,
				"segments sent again": again.length,
				"first time again after": {
					"under 100 ms": within(0, 100),
					"100 to 900 ms": within(100, 900),
					"900 to 1100 ms": within(900, 1100),
					"1100 ms or more": within(1100, Number.POSITIVE_INFINITY),
				},
			},
			"links of the flood": {
				opened: ends.length,
				"seen to end by the script": ends.filter(
					(e) => e["the script saw it end"],
				).length,
				"seconds they lasted": spread(ends.map((e) => e["end after, s"])),
				each: ends,
			},
		},
		null,
		"\t",
	)}\n`,
);
const resets = flood.filter((all) => all.some((s) => s.type === RESET));
const excerpt = resets.flatMap((all, n) => {
	const at = all.findIndex((s) => s.type === RESET);
	return all.slice(Math.max(0, at - 6), at + 1).map((s) => ({ scene: `reset ${n + 1}`, s }));
});
const rows = [...picked.map((s) => ({ scene: "ack with ranges", s })), ...excerpt];
writeFileSync(
	join(import.meta.dir, "step-w5-streams.jsonl"),
	rows
		.map(({ scene, s }) => {
			const frame = Buffer.from(s.frame);
			if (s.type === DATA) frame.fill(0, HEAD + 2);
			return `${JSON.stringify({ scene, from: s.target ? "target" : "agent", t: Number(s.t.toFixed(6)), frameHex: frame.toString("hex") })}\n`;
		})
		.join(""),
);
