/**
 * After the blind review: how streams end, read from the raw capture of the W3
 * lab, which is not committed. Offline, writes nothing to a router.
 *
 *   bun stream-ends.ts <agent pcap> <target pcap>
 *
 * step-w3-stream-ends.jsonl holds whole frames of five scenes. Every payload
 * byte after a segment's second is written as 00, and there is no digest.
 * control-stream-ends.json holds the counts over the whole capture.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { readAuth } from "../../harness/auth.ts";
import { isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const [DATA_FRAME, HELLO] = [3, 5];
const [SOURCE_PORT, DESTINATION_PORT, PAYLOAD, SEGMENT_DATA] = [70, 72, 74, 84];
const [DATA, ACK, RESET] = [2, 3, 5];
const WINBOX = 4;

const load = (file: string) =>
	parsePcap(readFileSync(file)).frames.filter((f) => isRomon(f.bytes));
const [agentFile, targetFile] = process.argv.slice(2);
if (!agentFile || !targetFile)
	throw new Error("usage: stream-ends.ts <agent pcap> <target pcap>");
const agentEnd = load(agentFile);
const targetEnd = load(targetFile);
const t0 = agentEnd[0]?.t ?? 0;
const source = (b: Uint8Array) => Buffer.from(b.subarray(6, 12)).toString("hex");
// Only the agent asks for a stream to port 4.
const agentMac = source(
	agentEnd.find(
		(f) =>
			f.bytes[14] === DATA_FRAME &&
			Buffer.from(f.bytes).readUInt16BE(DESTINATION_PORT) === WINBOX,
	)?.bytes ?? new Uint8Array(12),
);

const all = agentEnd
	.filter((f) => f.bytes[14] === DATA_FRAME)
	.map((f) => {
		const b = Buffer.from(f.bytes);
		const tx = source(b) === agentMac;
		return {
			s: f.t - t0,
			b,
			tx,
			/** The port on the agent's side: one per link. */
			port: b.readUInt16BE(tx ? SOURCE_PORT : DESTINATION_PORT),
			segment: b.length > PAYLOAD ? (b[PAYLOAD] ?? 0) : null,
			data: Math.max(0, b.length - SEGMENT_DATA),
		};
	});
type Row = (typeof all)[number];

// ── counts ──────────────────────────────────────────────────────────────
const empty = all.filter((f) => f.segment === null);
const answersTo = empty.map((f) => {
	const asked = all.findLast(
		(x) => !x.tx && x.s <= f.s && x.port + 0x8000 === f.port,
	);
	return asked ? Math.round((f.s - asked.s) * 1000) : null;
});
const resets = all.filter((f) => f.segment === RESET);
/** Streams whose last frames are the agent's, none of them answered. */
const silent = [...new Set(all.map((f) => f.port))].flatMap((port) => {
	const rows = all.filter((f) => f.port === port && f.segment !== null);
	const lastAnswer = rows.findLastIndex((f) => !f.tx);
	if (lastAnswer < 0) return [];
	// The frame right after an answer may only acknowledge it.
	const tail = rows
		.slice(lastAnswer + 1)
		.filter((f) => f.s - (rows[lastAnswer]?.s ?? 0) > 0.02);
	return tail.length > 1 ? [{ port, answered: rows[lastAnswer]?.s ?? 0, tail }] : [];
});
/** An agent's message into another link, 84 bytes: a logout it passes on. */
const nextForwarded = (after: number) =>
	all.find((f) => f.tx && f.segment === DATA && f.data === 84 && f.s > after);
const byAcks = silent.filter((x) => x.tail.every((f) => f.segment === ACK));
const byData = silent.filter((x) => x.tail.every((f) => f.segment === DATA));

const secrets = JSON.parse(
	readFileSync(
		join(process.env["HOME"] ?? "", ".local/state/m2ir-romon/secrets.json"),
		"utf8",
	),
) as Record<string, string>;
const known = { S1: secrets["romon-s1"] ?? "", S2: secrets["romon-s2"] ?? "" };
const restarts = (frames: typeof agentEnd, own: (mac: string) => boolean) => {
	const out: object[] = [];
	let last = -1n;
	for (const f of frames) {
		if (!own(source(f.bytes)) || f.bytes[15] !== 1) continue;
		const { sequence } = readAuth(f.bytes, known);
		if (sequence < last)
			out.push({ s: +(f.t - t0).toFixed(1), from: `${last}`, to: `${sequence}` });
		last = sequence;
	}
	return out;
};
const injected = (mac: string) => mac.startsWith("0299");
const round = (n: number) => Math.round(n * 1000) / 1000;
const control = {
	"data frames": all.length,
	"without payload": {
		frames: empty.length,
		"all from the agent": empty.every((f) => f.tx),
		"source port is 0x8000 more than the port last asked for": answersTo.filter(
			(ms) => ms !== null,
		).length,
		"longest ms after that segment": Math.max(...answersTo.map((x) => x ?? 0)),
	},
	"segment type 5": {
		frames: resets.length,
		"all from the target": resets.every((f) => !f.tx),
		"sequence and acknowledgement are those of a segment up to 0.1 s before":
			resets.filter((r) =>
				all.some(
					(x) =>
						x.tx &&
						x.port === r.port &&
						x.s <= r.s &&
						x.s > r.s - 0.1 &&
						x.b.subarray(76, 84).equals(r.b.subarray(76, 84)),
				),
			).length,
	},
	"streams that ended on unanswered acks alone": byAcks.map((x) => ({
		port: x.port,
		"last answer s": round(x.answered),
		"unanswered acks s": x.tail.map((f) => round(f.s)),
		"next forwarded logout s": round(nextForwarded(x.tail.at(-1)?.s ?? 0)?.s ?? 0),
	})),
	"streams that ended on unanswered data alone": byData.map((x) => ({
		port: x.port,
		sends: x.tail.length,
		"first s": round(x.tail[0]?.s ?? 0),
		"last after s": round((x.tail.at(-1)?.s ?? 0) - (x.tail[0]?.s ?? 0)),
	})),
	"sequence starts again": {
		agent: restarts(agentEnd, (m) => m === agentMac),
		target: restarts(targetEnd, (m) => m !== agentMac && !injected(m)),
	},
	"hello gaps over 8 s": Object.fromEntries(
		(["agent", "target"] as const).map((who) => {
			const s = targetEnd
				.filter(
					(f) =>
						f.bytes[14] === HELLO &&
						!injected(source(f.bytes)) &&
						(source(f.bytes) === agentMac) === (who === "agent"),
				)
				.map((f) => round(f.t - t0));
			return [
				who,
				s.slice(1).flatMap((x, i) => (x - (s[i] ?? x) > 8 ? [[s[i], x]] : [])),
			];
		}),
	),
};
// ── scenes ──────────────────────────────────────────────────────────────
const out: object[] = [];
function scene(name: string, rows: Row[]): void {
	const start = rows[0]?.s ?? 0;
	rows.forEach((f, seq) => {
		if (f.b[15] !== 0) throw new Error(`${name}: a hashed frame`);
		const b = Buffer.from(f.b);
		b.fill(0, Math.min(b.length, SEGMENT_DATA + 2));
		out.push({
			scene: name,
			seq,
			direction: f.tx ? "tx" : "rx",
			tMs: Math.round((f.s - start) * 1000),
			frameHex: b.toString("hex"),
		});
	});
}
const need = <T>(x: T | undefined, what: string): T => {
	if (x === undefined) throw new Error(`stream-ends: no ${what}`);
	return x;
};
const gone = need(empty[0], "frame without payload");
scene(
	"port gone",
	all
		.filter((f) => f.port === gone.port || f.port + 0x8000 === gone.port)
		.filter((f) => f.s > gone.s - 0.01)
		.slice(0, 4),
);
const reset = need(resets[0], "reset");
scene("reset", [
	need(
		all.findLast((f) => f.tx && f.port === reset.port && f.s <= reset.s),
		"segment before the reset",
	),
	reset,
]);
for (const [name, x] of [
	["acks unanswered", need(byAcks.at(-1), "idle end")],
	[
		"data unanswered",
		need(
			// One message and nothing else, so every send is the same one.
			byData.findLast((d) => d.tail.length === 11),
			"end by data",
		),
	],
] as const)
	scene(name, [
		need(
			all.findLast((f) => !f.tx && f.port === x.port),
			"last answer",
		),
		...x.tail,
		need(nextForwarded(x.tail.at(-1)?.s ?? 0), "forwarded logout"),
	]);
// The first link of `odd`: one message in each framing, on a 06 link.
const odd = need(
	all.find((f) => f.tx && f.data > 2 && f.b[SEGMENT_DATA + 1] === 1),
	"message in framing 01",
);
scene(
	"low byte",
	all.filter((f) => f.tx && f.port === odd.port && f.data > 1 && f.s < odd.s + 0.05),
);
// Both files or neither: every scene was found by now.
writeFileSync(
	join(import.meta.dir, "control-stream-ends.json"),
	`${JSON.stringify(control, null, "\t")}\n`,
);
writeFileSync(
	join(import.meta.dir, "step-w3-stream-ends.jsonl"),
	out.map((r) => `${JSON.stringify(r)}\n`).join(""),
);
console.log(`${out.length} frames`);
