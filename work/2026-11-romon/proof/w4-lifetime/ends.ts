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
import { homedir } from "node:os";
import { join } from "node:path";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const state = join(homedir(), ".local/state/m2ir-romon");
const here = (name: string) =>
	JSON.parse(readFileSync(join(import.meta.dir, name), "utf8"));
interface Lab {
	out: string;
	capture: string;
	transcript: string;
	/** A sweep that ended links, to count the others from. */
	sweep: string | null;
	/** The logins that ended links, in order: control file and case. */
	logins: Array<[file: string, index: number]>;
	/** Of these, the ones in part limit, with the last link opened before. */
	limit: Record<number, string>;
	/** Refused logins, by the time of the last connect before each. */
	refused: string[];
}
const fileOf = (manifest: {
	"romon-agent": { captures: { file: string }[] };
}) => manifest["romon-agent"].captures[0]?.file ?? "";
const LABS: Lab[] = [
	{
		out: "control-ends.json",
		capture: fileOf(here("control-captures.json")),
		transcript: "w4/step-w4-limit.jsonl",
		sweep: "20:52:46",
		logins: [
			["control-limit.json", 3],
			...[3, 5, 8, 10].map((i): [string, number] => ["control-full.json", i]),
			...[0, 1, 2].map((i): [string, number] => ["control-evict.json", i]),
		],
		limit: { 0: "as set up, again: after the close" },
		refused: ["21:04:50.5", "21:08:50.5"],
	},
	{
		out: "control-ends-rerun.json",
		capture: fileOf(here("control-rerun.json").captures),
		transcript: "w4-rerun/step-w4-limit.jsonl",
		sweep: null,
		logins: [
			["control-rerun.json limit", 0],
			["control-rerun.json limit", 3],
			...[3, 5, 8, 10].map((i): [string, number] => ["control-rerun.json full", i]),
		],
		limit: { 0: "as set up: after the close", 1: "as set up, again: other" },
		refused: [],
	},
];

const [CONNECT, ACCEPT, DATA, CLOSE] = [0, 1, 2, 4];
const WINBOX = 4;
type Side = "agent" | "target";
interface Stream {
	firstSequence: unknown;
	opened: number;
	/** The target answered the connect. */
	accepted: boolean;
	/** Data segments by sender. `repeat`: the same bytes were sent before. */
	data: Record<Side, { t: number; repeat: boolean }[]>;
	ranges: Set<string>;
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
					accepted: false,
					data: { agent: [], target: [] },
					ranges: new Set(),
					lastOfAgent: f.t,
					close: null,
				};
				byPort.set(port, s);
				streams.push(s);
			}
			continue;
		}
		if (!known) continue;
		if (by === "target" && type === ACCEPT) known.accepted = true;
		if (type === DATA) {
			const range = `${by} ${sequence} ${String(get("data.payload") ?? "").length}`;
			known.data[by].push({ t: f.t, repeat: known.ranges.has(range) });
			known.ranges.add(range);
		}
		if (by === "agent" && type !== CLOSE) known.lastOfAgent = f.t;
		if (type === CLOSE) known.close ??= { t: f.t, by };
	}
	return streams.filter((s) => s.accepted);
}

/** Ms from the last data up to `t`, null when there is none. */
const age = (s: Stream, by: Side, t: number, repeat = false) => {
	const last = s.data[by].findLast((d) => d.t <= t && d.repeat === repeat);
	return last ? Math.round((t - last.t) * 1000) : null;
};
type Ages = [target: number | null, agent: number | null];
const ages = (s: Stream, t: number): Ages => [
	age(s, "target", t),
	age(s, "agent", t),
];
const oldestFirst = (a: Ages, b: Ages) => (b[0] ?? 0) - (a[0] ?? 0);
const clock = (t: number) => new Date(t * 1000).toISOString().slice(11, 23);

// ── the client's side, from the transcript of part limit ─────────────────
interface Message {
	direction: "tx" | "rx";
	session: string;
	at: number;
	note?: string;
	decode: { entries: { key: string; value: unknown }[] };
}
const get = (m: Message, key: string) =>
	m.decode.entries.find((e) => e.key === key)?.value;
interface Link {
	id: number;
	note: string;
	asked: number;
	answered: number;
	/** When the client first heard that the link had ended. */
	loggedOut: number;
}
function linksOf(transcript: string): Link[] {
	const connects = new Map<string, Message>();
	const links = new Map<number, Link>();
	const lines = readFileSync(join(state, "transcripts", transcript), "utf8");
	for (const line of lines.trimEnd().split("\n")) {
		const m: Message = JSON.parse(line);
		const id = `${m.session} ${get(m, "0xff0006")}`;
		if (m.direction === "tx") {
			if (get(m, "0xff0007") === 2001) connects.set(id, m);
			continue;
		}
		const connect = connects.get(id);
		if (connect && get(m, "0x000006") === true) {
			const link = get(m, "0xfe0001") as number;
			links.set(link, {
				id: link,
				note: connect.note ?? "",
				asked: connect.at,
				answered: m.at,
				loggedOut: Infinity,
			});
		} else if (get(m, "0xff0007") === 0xfe0014) {
			const link = links.get((get(m, "0xff0002") as number[])[1] ?? 0);
			if (link) link.loggedOut = Math.min(link.loggedOut, m.at);
		}
	}
	return [...links.values()];
}
/**
 * The link of each stream open in a burst. A link belongs to the one handshake
 * that began between its request and its answer. The clocks of the capture and
 * the client differ by a constant, taken from the median of all pairs.
 */
function joinByTime(open: Stream[], links: Link[]): Map<Stream, Link> {
	const offsets = open
		.map((s, i) => s.opened * 1000 - (links[i]?.asked ?? 0))
		.sort((a, b) => a - b);
	const offset = offsets[Math.floor(offsets.length / 2)] ?? 0;
	const pairs = new Map<Stream, Link>();
	for (const l of links) {
		const own = open.filter((s) => {
			const at = s.opened * 1000 - offset;
			return at > l.asked - JITTER_MS && at < l.answered - JITTER_MS;
		});
		const [s] = own;
		if (!s || own.length !== 1 || pairs.has(s))
			throw new Error(`ends: ${own.length} handshakes for ${l.note}`);
		pairs.set(s, l);
	}
	if (pairs.size !== open.length)
		throw new Error(`ends: ${open.length} streams, ${pairs.size} links`);
	return pairs;
}

// All handshakes but the ones sent again were within 0.6 ms of the median.
const JITTER_MS = 1;
const BURST_S = 0.5;
const SWEEP_S = 180.011;
const TIME = {
	close: "the agent's first close",
	computed: "computed from the period; nothing ended",
	connect:
		"the answer to the last connect; the login was refused within 25 ms after it and is not in the capture",
};
function analyze(lab: Lab): void {
	const streams = streamsOf(lab.capture);
	/** Links open at `t`; the agent acks each at least every 10 s. */
	const openAt = (t: number) =>
		streams.filter(
			(s) =>
				s.opened < t && (s.close ? s.close.t >= t : s.lastOfAgent >= t - 11),
		);
	const closedBy = (t: number) => (s: Stream) =>
		s.close?.by === "agent" && s.close.t >= t && s.close.t < t + BURST_S;
	const moment = (
		kind: string,
		t: number,
		time: string,
		control: string | null = null,
		isEnded = closedBy(t),
	) => {
		const open = openAt(t);
		const list = (of: Stream[]) => of.map((s) => ages(s, t)).sort(oldestFirst);
		const ended = open.filter(isEnded);
		const repeats = ended.flatMap((s) => {
			const [fresh, again] = [age(s, "target", t), age(s, "target", t, true)];
			return fresh !== null && again !== null && again < fresh
				? [[fresh, again]]
				: [];
		});
		return {
			kind,
			at: clock(t),
			time,
			...(control ? { control } : {}),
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
	// parts ran, and must have the counts its control case has.
	const logins = endings.filter((t) => !swept.has(t));
	if (logins.length !== lab.logins.length)
		throw new Error(`ends: ${logins.length} bursts, not ${lab.logins.length}`);
	const links = linksOf(lab.transcript);
	for (const [i, t] of logins.entries()) {
		const [file, index] = lab.logins[i] ?? ["", 0];
		const lastLink = lab.limit[i];
		let isEnded = closedBy(t);
		if (lastLink !== undefined) {
			// Closes get lost in these bursts, so a link without one need not be
			// kept. The client's logouts tell.
			const open = openAt(t);
			const until = links.findIndex((l) => l.note === lastLink) + 1;
			const pairs = joinByTime(open, links.slice(until - open.length, until));
			const answered = Math.max(...[...pairs.values()].map((l) => l.answered));
			const heard = [...pairs.values()]
				.map((l) => l.loggedOut)
				.filter((x) => x > answered);
			const until1s = Math.min(...heard) + 1000;
			isEnded = (s) => (pairs.get(s)?.loggedOut ?? Infinity) < until1s;
			if (open.some((s) => closedBy(t)(s) && !isEnded(s)))
				throw new Error("ends: a closed link without a logout");
		}
		const m = moment(
			"login to a full agent",
			t,
			TIME.close,
			`${file} cases[${index}]`,
			isEnded,
		);
		const [name = "", part = ""] = file.split(" ");
		const all = part ? here(name)[part] : here(name);
		const c = all.cases[index];
		const counted = c.ended ?? c["ended in the end"]?.n;
		if (counted !== undefined && counted !== m.ended.length)
			throw new Error(`ends: ${m.ended.length} ended, ${counted} in ${file}`);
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
			` ${m.at} ${m.kind}: ended ${m.ended.length} (${m["closes captured"]} closes) from ${m.ended.at(-1)?.[0]} ms, kept ${m.kept.length} up to ${m.kept[0]?.[0]} ms, ${m["ended, new data and a later repeat"]?.length ?? 0} with a repeat, latest ${Math.min(...(m["ended, new data and a later repeat"] ?? []).map((x) => x[1] ?? 0))}`,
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
