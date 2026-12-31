/**
 * Offline: what the raw capture of the S1 and R5 lab says beyond the control
 * files. Reads the agent's end of the link, writes control-captures.json.
 *
 *   bun captures.ts <romon-agent-ether2-...pcap>
 *
 * - port-gone: how many the agent sent in each burst of the short loop
 * - late: the pings of the router itself whose answer met a closed port
 * - pieces: sizes, and the ids of each router in order
 * - lost: port 3 streams that ended after the link went down
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { isRomon } from "../../harness/overlay.ts";
import { framesFrom } from "../../harness/pcap.ts";

const [DATA, PING, SSH, GONE] = [3, 1, 3, 0x8000];
/** One hop: the piece word, the ports, and a segment's type. */
const [DATAGRAM, WORD, PORTS, SEGMENT] = [56, 58, 70, 74];
const [CONNECT, SEND, ACK] = [0, 2, 3];
const path = process.argv[2];
if (!path) throw new Error("usage: captures.ts <pcap of the agent's ether2>");

const all = framesFrom(readFileSync(path), 24).filter(
	(f) => isRomon(f.bytes) && f.bytes[14] === DATA,
);
/** The first data frame of the capture is the agent's: it opens everything. */
const AGENT = Buffer.from(all[0]?.bytes ?? []).toString("hex", 6, 12);
const rows = all.map((f) => {
	const b = Buffer.from(f.bytes);
	const word = b.readUInt16BE(WORD);
	const first = (word & 0xfff8) === 0;
	return {
		t: f.t,
		from: b.toString("hex", 6, 12) === AGENT ? "agent" : "target",
		bytes: b.length,
		id: b.readUInt16BE(DATAGRAM),
		word,
		source: first ? b.readUInt16BE(PORTS) : null,
		destination: first ? b.readUInt16BE(PORTS + 2) : null,
		type: b[SEGMENT],
		sequence: b.length >= SEGMENT + 10 ? b.readUInt32BE(SEGMENT + 2) : 0,
		payload: b.subarray(SEGMENT),
	};
});
const ms = (s: number) => Math.round(s * 10_000) / 10;

// ── port-gone ───────────────────────────────────────────────────────────
const gone = rows.filter(
	(r) =>
		r.from === "agent" &&
		r.destination === PING &&
		r.bytes === SEGMENT &&
		(r.source ?? 0) >= GONE,
);
const bursts: Array<typeof gone> = [];
for (const g of gone) {
	const last = bursts.at(-1);
	if (last && g.t - (last.at(-1)?.t ?? 0) < 0.03) last.push(g);
	else bursts.push([g]);
}

// ── late answers ────────────────────────────────────────────────────────
/** A ping as the router sends it: 32 bytes, a count and zeros. */
const own = (r: (typeof rows)[number]) =>
	r.destination === PING &&
	r.payload.length === 32 &&
	r.payload.subarray(4).every((x) => x === 0);
const late = bursts.flatMap((b) => {
	const [g] = b;
	const port = (g?.source ?? 0) - GONE;
	const at = rows.indexOf(g as (typeof rows)[number]);
	const before = rows.slice(0, at);
	const answer = before.findLast(
		(r) => r.from === "target" && r.destination === port,
	);
	// The pings of one command share a port: the count tells them apart.
	const asked = before.findLast(
		(r) =>
			r.from === "agent" &&
			r.source === port &&
			answer?.payload.equals(r.payload),
	);
	if (!g || !answer || !asked || !own(asked)) return [];
	return [
		{
			"answered after, ms": ms(answer.t - asked.t),
			"port-gone after, ms": ms(g.t - asked.t),
			"port-gone frames": b.length,
		},
	];
});

// ── pieces ──────────────────────────────────────────────────────────────
const pieces = rows.filter((r) => r.word & 1 && r.from === "agent");
const sizes = [
	...new Set(pieces.filter((r) => !(r.word & 2)).map((r) => r.bytes)),
];

// ── lost streams ────────────────────────────────────────────────────────
const lost = rows
	.filter(
		(r) => r.from === "agent" && r.destination === SSH && r.type === CONNECT,
	)
	.flatMap((c, i, opens) => {
		const next = opens.slice(i + 1).find((o) => o.source === c.source);
		const mine = rows.filter(
			(r) =>
				r.t >= c.t &&
				r.t < Math.min(next?.t ?? Number.POSITIVE_INFINITY, c.t + 60) &&
				((r.source === c.source && r.destination === SSH) ||
					(r.source === SSH && r.destination === c.source)),
		);
		const heard = mine.findLast((r) => r.from === "target");
		if (!heard) return [];
		const after = mine.filter((r) => r.t > heard.t && r.from === "agent");
		const data = after.filter((r) => r.type === SEND);
		const acks = after.filter((r) => r.type === ACK);
		const again = data.filter((r) => r.sequence === data[0]?.sequence);
		// Quiet at the end for 5 s or more, or one segment sent again and again.
		const span = (after.at(-1)?.t ?? 0) - heard.t;
		if (again.length < 5 && span < 5) return [];
		return [
			{
				"last frame of the target, ms after the connect": ms(heard.t - c.t),
				"acks of the agent after it, ms after the connect": acks.map((r) =>
					ms(r.t - c.t),
				),
				"one segment sent, times": again.length,
				"within, ms": again.length
					? ms((again.at(-1)?.t ?? 0) - (again[0]?.t ?? 0))
					: 0,
			},
		];
	});

const out = {
	capture: basename(path),
	"data frames": rows.length,
	"port-gone bursts": bursts.map((b) => ({
		frames: b.length,
		"within, ms": ms((b.at(-1)?.t ?? 0) - (b[0]?.t ?? 0)),
	})),
	"pings of the router answered at a closed port": late,
	"pieces of the agent": {
		frames: pieces.length,
		"frame bytes of those that are not last": sizes,
		"ids start at": pieces[0]?.id,
	},
	"port 3 streams with a lost peer": lost,
};
writeFileSync(
	join(import.meta.dir, "control-captures.json"),
	`${JSON.stringify(out, null, "\t")}\n`,
);
console.log(JSON.stringify(out, null, 1));
