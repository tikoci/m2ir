/**
 * What the agent's own link endings go by, read from the raw captures of W4.
 *
 *   bun work/2026-11-romon/proof/w4-lifetime/ends.ts
 *
 * Offline. Needs the captures of both labs and the transcripts of part limit,
 * all outside the repo. Writes control-ends.json and, for the second lab,
 * control-ends-rerun.json: for each moment the agent ended links, for each
 * sweep, and for the refused logins to a full agent, how old the last new data
 * of the target and of the agent was on every open link. Times and counts only.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";
import {
	clockOffset,
	JITTER_MS,
	type Link,
	linksOf,
	messagesOf,
	state,
} from "./client-side.ts";

const here = (name: string) =>
	JSON.parse(readFileSync(join(import.meta.dir, name), "utf8"));
interface Login {
	/** Control file, or part of a rerun file, and the index of its case. */
	control: [file: string, index: number];
	/** The key of the case that counts the ended links, null when none does. */
	count: string | null;
	/** In part limit the client's logouts tell which links ended; its filling. */
	filling?: "as set up" | "as set up, again";
	/** Whether it came before or after the session with the links closed. */
	phase?: "before" | "after";
}
interface Lab {
	out: string;
	capture: string;
	transcript: string;
	/** A sweep that ended links, to count the others from. */
	sweep: string | null;
	/** The logins that ended links, in the order the parts ran. */
	logins: Login[];
	/** Refused logins, by the time of the last connect before each. */
	refused: string[];
}
const fileOf = (manifest: {
	"romon-agent": { captures: { file: string }[] };
}) => manifest["romon-agent"].captures[0]?.file ?? "";
const fullLogins = (file: string): Login[] =>
	[3, 5, 8, 10].map((i) => ({ control: [file, i], count: "ended in the end" }));
const LABS: Lab[] = [
	{
		out: "control-ends.json",
		capture: fileOf(here("control-captures.json")),
		transcript: "w4/step-w4-limit.jsonl",
		sweep: "20:52:46",
		logins: [
			// The case counts two sessions with the links, so it confirms nothing.
			{
				control: ["control-limit.json", 3],
				count: null,
				filling: "as set up, again",
				phase: "after",
			},
			...fullLogins("control-full.json"),
			...[0, 1, 2].map(
				(i): Login => ({ control: ["control-evict.json", i], count: "ended" }),
			),
		],
		refused: ["21:04:50.5", "21:08:50.5"],
	},
	{
		out: "control-ends-rerun.json",
		capture: fileOf(here("control-rerun.json").captures),
		transcript: "w4-rerun/step-w4-limit.jsonl",
		sweep: null,
		logins: [
			{
				control: ["control-rerun.json limit", 0],
				count: "links ended by that",
				filling: "as set up",
				phase: "after",
			},
			// This login came before the window the case counts.
			{
				control: ["control-rerun.json limit", 3],
				count: null,
				filling: "as set up, again",
				phase: "before",
			},
			...fullLogins("control-rerun.json full"),
		],
		refused: [],
	},
];

const [CONNECT, ACCEPT, DATA, CLOSE] = [0, 1, 2, 4];
const WINBOX = 4;
type Side = "agent" | "target";
interface Segment {
	t: number;
	sequence: number;
	bytes: number;
	/** The first copy, when the same range was sent before. */
	repeats: Segment | null;
}
interface Stream {
	firstSequence: unknown;
	opened: number;
	/** When the target accepted this very connect. */
	accepted: number | null;
	data: Record<Side, Segment[]>;
	/** Data segments seen, by sender, sequence number and length. */
	ranges: Map<string, Segment>;
	lastOfAgent: number;
	close: { t: number; by: Side } | null;
}
function streamsOf(capture: string): Stream[] {
	const streams: Stream[] = [];
	const byPort = new Map<number, Stream>();
	for (const f of parsePcap(readFileSync(join(state, "captures", capture)))
		.frames) {
		if (!isRomon(f.bytes)) continue;
		const r = toFrameRecord(f, { nic: "", capturePoint: "", t0: 0 });
		const get = (name: string) => field(r.decode, name);
		if (get("stream.type") === undefined) continue;
		const type = Number(get("stream.type"));
		const src = Number(get("data.source-port"));
		const dst = Number(get("data.destination-port"));
		const by: Side = dst === WINBOX ? "agent" : "target";
		const port = by === "agent" ? src : dst;
		const sequence = get("stream.sequence");
		const known = byPort.get(port);
		if (by === "agent" && type === CONNECT) {
			// The same first number again is the same connect, sent again.
			if (known?.firstSequence !== sequence) {
				const s: Stream = {
					firstSequence: sequence,
					opened: f.t,
					accepted: null,
					data: { agent: [], target: [] },
					ranges: new Map(),
					lastOfAgent: f.t,
					close: null,
				};
				byPort.set(port, s);
				streams.push(s);
			}
			continue;
		}
		if (!known) continue;
		if (
			by === "target" &&
			type === ACCEPT &&
			get("stream.acknowledgement") === known.firstSequence
		)
			known.accepted ??= f.t;
		if (type === DATA) {
			const bytes = String(get("data.payload") ?? "").length / 2;
			const range = `${by} ${sequence} ${bytes}`;
			const repeats = known.ranges.get(range) ?? null;
			const segment = { t: f.t, sequence: Number(sequence), bytes, repeats };
			known.data[by].push(segment);
			if (!repeats) known.ranges.set(range, segment);
		}
		if (by === "agent" && type !== CLOSE) known.lastOfAgent = f.t;
		if (type === CLOSE) known.close ??= { t: f.t, by };
	}
	return streams;
}

const msSince = (then: number, t: number) => Math.round((t - then) * 1000);
const lastData = (s: Stream, by: Side, t: number, isRepeat = false) =>
	s.data[by].findLast((d) => d.t <= t && (d.repeats !== null) === isRepeat);
/** Ms from the last new data up to `t`, null when there is none. */
const age = (s: Stream, by: Side, t: number) => {
	const last = lastData(s, by, t);
	return last ? msSince(last.t, t) : null;
};
type Ages = [target: number | null, agent: number | null];
const ages = (s: Stream, t: number): Ages => [
	age(s, "target", t),
	age(s, "agent", t),
];
const oldestFirst = (a: Ages, b: Ages) => (b[0] ?? 0) - (a[0] ?? 0);
const clock = (t: number) => new Date(t * 1000).toISOString().slice(11, 23);

/** The link of a stream: its handshake began between request and answer. */
function linkOf(s: Stream, links: Link[], offset: number): Link {
	const at = s.opened * 1000 - offset;
	const own = links.filter(
		(l) => at > l.asked - JITTER_MS && at < l.answered - JITTER_MS,
	);
	if (!own[0] || own.length > 1)
		throw new Error(`ends: ${own.length} links for the stream of ${clock(s.opened)}`);
	return own[0];
}

const BURST_S = 0.5;
const SWEEP_S = 180.011;
const TIME = {
	close: "the agent's first close",
	computed: "computed from the period; nothing ended",
	connect:
		"the answer to the last connect; the refused login came right after it and is not in the capture, so the ages were somewhat higher",
};
function analyze(lab: Lab): void {
	const streams = streamsOf(lab.capture);
	/** Links accepted and open at `t`; the agent acks each at least every 10 s. */
	const openAt = (t: number) =>
		streams.filter(
			(s) =>
				s.accepted !== null &&
				s.accepted < t &&
				(s.close ? s.close.t >= t : s.lastOfAgent >= t - 11),
		);
	const closedBy = (t: number) => (s: Stream) =>
		s.close?.by === "agent" && s.close.t >= t && s.close.t < t + BURST_S;
	const moment = (
		kind: string,
		t: number,
		time: string,
		isEnded = closedBy(t),
		extra: { control?: string; "counted by"?: string } = {},
	) => {
		const open = openAt(t);
		const list = (of: Stream[]) => of.map((s) => ages(s, t)).sort(oldestFirst);
		const ended = open.filter(isEnded);
		const repeats = ended.flatMap((s) => {
			const [fresh, again] = [
				lastData(s, "target", t),
				lastData(s, "target", t, true),
			];
			return fresh && again?.repeats && again.t > fresh.t
				? [
						{
							new: msSince(fresh.t, t),
							repeat: msSince(again.t, t),
							"first copy": msSince(again.repeats.t, t),
							sequence: again.sequence,
							bytes: again.bytes,
						},
					]
				: [];
		});
		return {
			kind,
			at: clock(t),
			time,
			...extra,
			"ended, longest open ms": ended.length
				? Math.round(Math.max(...ended.map((s) => t - s.opened)) * 1000)
				: null,
			"closes captured": open.filter(closedBy(t)).length,
			ended: list(ended),
			kept: list(open.filter((s) => !isEnded(s))),
			...(repeats.length > 0
				? { "ended, new data and a later repeat": repeats }
				: {}),
		};
	};

	const closes = streams
		.flatMap((s) => (s.close?.by === "agent" ? [s.close.t] : []))
		.sort((a, b) => a - b);
	const endings = closes.filter(
		(t, i) => i === 0 || t - (closes[i - 1] ?? 0) > BURST_S,
	);
	const out: ReturnType<typeof moment>[] = [];
	const swept = new Set<number>();
	const last = Math.max(...streams.map((s) => s.lastOfAgent));
	if (lab.sweep) {
		const from = lab.sweep;
		const first = endings.find((x) => clock(x).startsWith(from));
		if (!first) throw new Error(`ends: nothing ended at ${from}`);
		for (let k = -2; first + k * SWEEP_S < last; k++) {
			const due = first + k * SWEEP_S;
			const seen = endings.find((t) => Math.abs(t - due) < 0.1);
			if (seen) swept.add(seen);
			out.push(moment("sweep", seen ?? due, seen ? TIME.close : TIME.computed));
		}
	}

	// Every other burst is a direct login to a full agent, in the order the
	// parts ran.
	const logins = endings.filter((t) => !swept.has(t));
	if (logins.length !== lab.logins.length)
		throw new Error(`ends: ${logins.length} bursts, not ${lab.logins.length}`);
	const links = linksOf(lab.transcript);
	const offset = clockOffset(
		streams.map((s) => s.opened * 1000),
		links,
	);
	for (const [i, login] of lab.logins.entries()) {
		const t = logins[i] ?? 0;
		let isEnded = closedBy(t);
		const { filling } = login;
		if (filling) {
			// After the close the script sends this connect, and then logs in.
			const next = messagesOf(lab.transcript).find(
				(m) => m.note === `${filling}: after the close`,
			);
			if (!next) throw new Error(`ends: no connect after ${filling}`);
			if ((t * 1000 > next.at + offset ? "after" : "before") !== login.phase)
				throw new Error(`ends: ${clock(t)} is not ${login.phase} the close`);
			// Closes get lost in these bursts, so a link without one need not be
			// kept. The client's logouts tell, from the first close to 1 s later.
			const heard = new Map(
				openAt(t).map((s) => [s, linkOf(s, links, offset).loggedOut + offset]),
			);
			if (new Set(openAt(t).map((s) => linkOf(s, links, offset))).size !== heard.size)
				throw new Error("ends: one link for two streams");
			for (const s of openAt(t)) {
				const { note } = linkOf(s, links, offset);
				if (!/^(:| \d)/.test(note.slice(filling.length)) || !note.startsWith(filling))
					throw new Error(`ends: ${note} is not of ${filling}`);
			}
			isEnded = (s) => {
				const at = heard.get(s) ?? Infinity;
				return at > t * 1000 - 10 && at < t * 1000 + 1000;
			};
			if (openAt(t).some((s) => closedBy(t)(s) && !isEnded(s)))
				throw new Error("ends: a closed link without a logout");
		}
		const [file, index] = login.control;
		const m = moment("login to a full agent", t, TIME.close, isEnded, {
			control: `${file} cases[${index}]`,
			"counted by": [
				login.filling ? "the client's logouts" : "the closes",
				...(login.count ? ["the control case"] : []),
			].join(" and "),
		});
		if (login.count) {
			const [name = "", part = ""] = file.split(" ");
			const all = part ? here(name)[part] : here(name);
			const counted = all.cases[index][login.count];
			const n = typeof counted === "number" ? counted : counted?.n;
			if (n !== m.ended.length)
				throw new Error(`ends: ${m.ended.length} ended, ${n} in ${file}`);
		}
		out.push(m);
	}

	for (const at of lab.refused) {
		const s = streams.findLast((x) => clock(x.opened).startsWith(at));
		const answered = s?.data.target.findLast((d) => d.t < s.opened + 1.1);
		if (!answered) throw new Error(`ends: no connect at ${at}`);
		out.push(moment("refused login to a full agent", answered.t, TIME.connect));
	}

	out.sort((a, b) => a.at.localeCompare(b.at));
	console.log(lab.out);
	for (const m of out)
		console.log(
			` ${m.at} ${m.kind}: ended ${m.ended.length} (${m["closes captured"]} closes) from ${m.ended.at(-1)?.[0]} ms, kept ${m.kept.length} up to ${m.kept[0]?.[0]} ms, ${m["ended, new data and a later repeat"]?.length ?? 0} with a repeat`,
		);
	const lines = out.map((m) => `\t\t${JSON.stringify(m)}`).join(",\n");
	const pairs =
		"ms since the last new data of [the target, the agent] on one link that had been accepted; null when there was none. New: the capture has no earlier segment with the same sequence number and length";
	writeFileSync(
		join(import.meta.dir, lab.out),
		`{\n\t"capture": ${JSON.stringify(lab.capture)},\n\t"pairs": ${JSON.stringify(pairs)},\n\t"moments": [\n${lines}\n\t]\n}\n`,
	);
}
for (const lab of LABS) analyze(lab);
