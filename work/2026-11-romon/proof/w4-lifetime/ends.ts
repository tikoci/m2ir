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
/** A burst of endings in part limit, named by the last link opened before it. */
interface Burst {
	at: string;
	lastLink: string;
}
interface Lab {
	out: string;
	capture: string;
	transcript: string;
	/** A sweep that ended links, to count the others from. */
	sweep: string | null;
	bursts: Burst[];
	/**
	 * Logins to a full agent that were refused. They go over ether1, which was
	 * not captured. Each came within 40 ms after the last connect of its filling
	 * had been answered; the times are those of these connects.
	 */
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
		bursts: [{ at: "21:06:59.3", lastLink: "as set up, again: after the close" }],
		refused: ["21:04:50.5", "21:08:50.5"],
	},
	{
		out: "control-ends-rerun.json",
		capture: fileOf(here("control-rerun.json").captures),
		transcript: "w4-rerun/step-w4-limit.jsonl",
		sweep: null,
		bursts: [
			{ at: "02:49:30.3", lastLink: "as set up: after the close" },
			{ at: "02:51:07.8", lastLink: "as set up, again: other" },
		],
		refused: [],
	},
];

const [CONNECT, DATA, CLOSE] = [0, 2, 4];
const WINBOX = 4;
interface Stream {
	port: number;
	firstSequence: unknown;
	opened: number;
	/** Times of data segments by sender, those sent again left out. */
	data: { agent: number[]; target: number[] };
	/** The end of the data seen so far, by sender. */
	next: { agent: number; target: number };
	lastOfAgent: number;
	close: { t: number; by: "agent" | "target" } | null;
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
		const by = dst === WINBOX ? "agent" : "target";
		const port = by === "agent" ? src : dst;
		const known = byPort.get(port);
		if (by === "agent" && type === CONNECT) {
			// The same first number again is the same connect, sent again.
			const firstSequence = get("stream.sequence");
			if (known?.firstSequence !== firstSequence) {
				const s: Stream = {
					port,
					firstSequence,
					opened: f.t,
					data: { agent: [], target: [] },
					next: { agent: 0, target: 0 },
					lastOfAgent: f.t,
					close: null,
				};
				byPort.set(port, s);
				streams.push(s);
			}
			continue;
		}
		if (!known) continue;
		if (type === DATA) {
			const start = Number(get("stream.sequence"));
			const end = start + String(get("data.payload") ?? "").length / 2;
			// Sequence numbers wrap at 2^32; no data segment is near half of that.
			const ahead = (end - known.next[by]) >>> 0;
			if (known.next[by] === 0 || (ahead > 0 && ahead < 2 ** 31)) {
				known.next[by] = end >>> 0;
				known.data[by].push(f.t);
			}
		}
		if (by === "agent" && type !== CLOSE) known.lastOfAgent = f.t;
		if (type === CLOSE) known.close ??= { t: f.t, by };
	}
	return streams;
}

/** Milliseconds from the last of `times` up to `t`, null when there is none. */
const age = (times: number[], t: number) => {
	const last = times.findLast((x) => x <= t);
	return last === undefined ? null : Math.round((t - last) * 1000);
};
type Ages = [target: number | null, agent: number | null];
const ages = (s: Stream, t: number): Ages => [
	age(s.data.target, t),
	age(s.data.agent, t),
];
const oldestFirst = (a: Ages, b: Ages) => (b[0] ?? 0) - (a[0] ?? 0);
const clock = (t: number) => new Date(t * 1000).toISOString().slice(11, 23);

interface Message {
	direction: "tx" | "rx";
	session: string;
	at: number;
	note?: string;
	decode: { entries: { key: string; value: unknown }[] };
}
const get = (m: Message, key: string) =>
	m.decode.entries.find((e) => e.key === key)?.value;

const BURST_S = 0.5;
const SWEEP_S = 180.011;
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
	const moment = (kind: string, t: number, isEnded = closedBy(t)) => {
		const open = openAt(t);
		const list = (of: Stream[]) => of.map((s) => ages(s, t)).sort(oldestFirst);
		const ended = open.filter(isEnded);
		return {
			kind,
			at: clock(t),
			"ended, longest open ms": ended.length
				? Math.round(Math.max(...ended.map((s) => t - s.opened)) * 1000)
				: null,
			ended: list(ended),
			kept: list(open.filter((s) => !isEnded(s))),
		};
	};

	const closes = streams
		.flatMap((s) => (s.close?.by === "agent" ? [s.close.t] : []))
		.sort((a, b) => a - b);
	const endings = closes.filter(
		(t, i) => i === 0 || t - (closes[i - 1] ?? 0) > BURST_S,
	);
	const near = (at: string) => {
		const t = endings.find((x) => clock(x).startsWith(at));
		if (t === undefined) throw new Error(`ends: nothing ended at ${at}`);
		return t;
	};
	const sweeps: number[] = [];
	const last = Math.max(...streams.map((s) => s.lastOfAgent));
	if (lab.sweep) {
		const first = near(lab.sweep);
		for (let k = -2; first + k * SWEEP_S < last; k++) {
			const due = first + k * SWEEP_S;
			sweeps.push(endings.find((t) => Math.abs(t - due) < 0.1) ?? due);
		}
	}

	// ── the bursts of part limit ─────────────────────────────────────────
	// Closes get lost there, so a link without one need not be kept. The
	// client's logouts tell. Links and streams were opened one by one, so the
	// last n link ids are those of the n streams open at that moment.
	const transcript: Message[] = readFileSync(
		join(state, "transcripts", lab.transcript),
		"utf8",
	)
		.trimEnd()
		.split("\n")
		.map((l) => JSON.parse(l));
	const connects = new Map<string, Message>();
	const links: { id: number; note: string; at: number }[] = [];
	const logouts = new Map<number, number>();
	for (const m of transcript) {
		const id = `${m.session} ${get(m, "0xff0006")}`;
		const connect = connects.get(id);
		if (m.direction === "tx" && get(m, "0xff0007") === 2001)
			connects.set(id, m);
		else if (m.direction === "rx" && connect && get(m, "0x000006") === true)
			links.push({
				id: get(m, "0xfe0001") as number,
				note: connect.note ?? "",
				at: m.at,
			});
		else if (m.direction === "rx" && get(m, "0xff0007") === 0xfe0014) {
			const link = (get(m, "0xff0002") as number[])[1] ?? 0;
			if (!logouts.has(link)) logouts.set(link, m.at);
		}
	}
	const endedInBurst = new Map<number, Set<Stream>>();
	for (const b of lab.bursts) {
		const t = near(b.at);
		const open = openAt(t);
		const until = links.findIndex((l) => l.note === b.lastLink) + 1;
		const own = links.slice(until - open.length, until);
		if (until === 0 || own.length !== open.length || open.length < 300)
			throw new Error(`ends: ${own.length} links, ${open.length} streams`);
		const since = own.at(-1)?.at ?? 0;
		const first = Math.min(
			...own.map((l) => logouts.get(l.id) ?? Infinity).filter((x) => x > since),
		);
		const ended = new Set(
			open.filter((_, i) => (logouts.get(own[i]?.id ?? 0) ?? Infinity) < first + 1000),
		);
		for (const s of open)
			if (closedBy(t)(s) && !ended.has(s))
				throw new Error("ends: a closed link without a logout");
		endedInBurst.set(t, ended);
	}

	const refused = lab.refused.map((at) => {
		const s = streams.findLast((x) => clock(x.opened).startsWith(at));
		const answered = s?.data.target.findLast((t) => t < s.opened + 1.1);
		if (!answered) throw new Error(`ends: no connect at ${at}`);
		return answered;
	});

	const out = [
		...sweeps.map((t) => moment("sweep", t)),
		...endings
			.filter((t) => !sweeps.includes(t))
			.map((t) => {
				const ended = endedInBurst.get(t);
				return moment(
					"login to a full agent",
					t,
					ended ? (s) => ended.has(s) : undefined,
				);
			}),
		...refused.map((t) => moment("refused login to a full agent", t)),
	].sort((a, b) => a.at.localeCompare(b.at));
	console.log(lab.out);
	for (const m of out)
		console.log(
			` ${m.at} ${m.kind}: ended ${m.ended.length} from ${m.ended.at(-1)?.[0]} ms, kept ${m.kept.length} up to ${m.kept[0]?.[0]} ms`,
		);
	const lines = out.map((m) => `\t\t${JSON.stringify(m)}`).join(",\n");
	writeFileSync(
		join(import.meta.dir, lab.out),
		`{\n\t"capture": ${JSON.stringify(lab.capture)},\n\t"pairs": "ms since the last new data of [the target, the agent] on one link; null when there was none. Segments sent again do not count. The time of a sweep that ended none is computed from the period",\n\t"moments": [\n${lines}\n\t]\n}\n`,
	);
}
for (const lab of LABS) analyze(lab);
