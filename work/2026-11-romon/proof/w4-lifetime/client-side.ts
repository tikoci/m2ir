/**
 * The client's side of the W4 links, and its clock against the capture's. Read
 * from transcripts, offline; used by ends.ts and late-login.ts.
 */
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { isLinkRefusal } from "../../harness/refusal.ts";

export const state = join(homedir(), ".local/state/m2ir-romon");
export interface Message {
	direction: "tx" | "rx";
	session: string;
	at: number;
	note?: string;
	decode: { entries: { key: string; value: unknown }[] };
}
export const get = (m: Message, key: string) =>
	m.decode.entries.find((e) => e.key === key)?.value;
export interface Link {
	id: number;
	note: string;
	asked: number;
	answered: number;
	loggedIn: boolean;
	reply: Message["decode"];
	/** When the client first heard that the link had ended. */
	loggedOut: number;
}
export const messagesOf = (transcript: string): Message[] =>
	readFileSync(join(state, "transcripts", transcript), "utf8")
		.trimEnd()
		.split("\n")
		.map((line) => JSON.parse(line));
const [TO, ID, ERROR] = ["0xff0001", "0xff0006", "0xff0008"];
/** What the reads of w4.ts part late waited for, and `settled` in leg.ts. */
const [READ_MS, SETTLING_MS] = [3000, 1000];
const SETTLING = "early reply, settling";
/**
 * Each request sent to a link after its reply, under whichever low byte, and how
 * it went in the time the script waited. A link id nobody has is refused without
 * the request id, so with two requests waiting on one path it is unclear whose
 * refusal that was.
 */
export function requestsTo(messages: readonly Message[], link: Link) {
	const asked = messages
		.filter(
			(m) =>
				m.direction === "tx" &&
				((get(m, TO) as number[])[1] ?? 0) >> 8 === link.id >> 8,
		)
		.map((tx) => ({
			tx,
			to: get(tx, TO) as number[],
			deadline: tx.at + (tx.note === SETTLING ? SETTLING_MS : READ_MS),
			outcome: "no answer",
			ms: null as number | null,
		}));
	const waiting = new Set<(typeof asked)[number]>();
	// In transcript order: a refusal can only be for a request then waiting.
	for (const m of messages) {
		if (m.direction === "tx") {
			const own = asked.find((r) => r.tx === m);
			if (own) waiting.add(own);
			continue;
		}
		for (const r of waiting) if (m.at > r.deadline) waiting.delete(r);
		const here = [...waiting].filter((r) => r.tx.session === m.session);
		const byId = here.find((r) => get(m, ID) === get(r.tx, ID));
		const refused = here.filter((r) => isLinkRefusal(m.decode.entries, r.to));
		for (const r of byId ? [byId] : refused) {
			if (!byId && refused.length > 1) {
				r.outcome = "unclear"; // unless its own reply comes yet
				continue;
			}
			r.outcome = get(m, ERROR) === undefined ? "ok" : "refused";
			r.ms = m.at - r.tx.at;
			waiting.delete(r);
		}
	}
	return asked.map((r) => ({
		id: `0x${(r.to[1] ?? 0).toString(16)}`,
		"sent, ms after the reply": r.tx.at - link.answered,
		outcome: r.outcome,
		"after ms": r.ms,
	}));
}
export const linksOf = (transcript: string) => linksIn(messagesOf(transcript));
/**
 * The links by their counter, id >> 8: the low byte can change on the way, from
 * 05 to 06 after an early reply, or to 00 in a logout.
 */
export function linksIn(messages: readonly Message[]): Link[] {
	const connects = new Map<string, Message>();
	const links = new Map<number, Link>();
	for (const m of messages) {
		const id = `${m.session} ${get(m, "0xff0006")}`;
		if (m.direction === "tx") {
			if (get(m, "0xff0007") === 2001) connects.set(id, m);
			continue;
		}
		const connect = connects.get(id);
		const link = get(m, "0xfe0001");
		if (connect && typeof link === "number") {
			links.set(link >> 8, {
				id: link,
				note: connect.note ?? "",
				asked: connect.at,
				answered: m.at,
				loggedIn: get(m, "0x000006") === true,
				reply: m.decode,
				loggedOut: Infinity,
			});
		} else if (get(m, "0xff0007") === 0xfe0014) {
			const link = links.get(((get(m, "0xff0002") as number[])[1] ?? 0) >> 8);
			if (link) link.loggedOut = Math.min(link.loggedOut, m.at);
		}
	}
	return [...links.values()];
}
/**
 * What to add to the client's clock to get the capture's, in ms. The right offset
 * puts a handshake within JITTER_MS of almost every request, any other only of
 * some by chance. No order or count of links goes into it.
 *
 * No offset is left out. The best window for a set of pairs starts at one of
 * them, so the gap of every pair of a request and a handshake is tried as the
 * start. The pairs in a window are at least the requests it can serve, so once
 * no window has more pairs than the runner-up has requests, none can beat it.
 */
export function clockOffset(
	handshakes: readonly number[],
	links: readonly Link[],
): number {
	const opened = [...handshakes].sort((a, b) => a - b);
	const asked = links.map((l) => l.asked).sort((a, b) => a - b);
	/** From each request to a handshake of its own within `reach` ms of it. */
	const gaps = (offset: number, reach: number) => {
		const found: number[] = [];
		let i = 0;
		for (const t of asked) {
			while ((opened[i] ?? Infinity) < t + offset - reach) i++;
			const gap = (opened[i] ?? Infinity) - t - offset;
			if (gap <= reach) {
				found.push(gap);
				i++;
			}
		}
		return found.sort((a, b) => a - b);
	};
	// A little wider than the jitter, for the rounding of sums.
	const REACH = JITTER_MS + 1e-6;
	const starts = new Float64Array(opened.length * asked.length);
	for (const [i, t] of opened.entries())
		for (const [j, a] of asked.entries()) starts[i * asked.length + j] = t - a;
	starts.sort();
	let end = 0;
	const windows = Array.from(starts, (start, i) => {
		while ((starts[end] ?? Infinity) <= start + 2 * REACH) end++;
		return { offset: start + REACH, pairs: end - i };
	}).sort((a, b) => b.pairs - a.pairs);
	/** The best offset, or the best one that is not next to `not`. */
	const search = (not?: number) => {
		let best = { offset: 0, n: 0 };
		for (const { offset, pairs } of windows) {
			if (pairs <= best.n) break;
			if (not !== undefined && Math.abs(offset - not) <= 3 * JITTER_MS) continue;
			const { length: n } = gaps(offset, REACH);
			if (n > best.n) best = { offset, n };
		}
		return best;
	};
	const found = search();
	const near = gaps(found.offset, 3 * JITTER_MS);
	const best = { ...found, offset: found.offset + (near[near.length >> 1] ?? 0) };
	const next = search(best.offset);
	console.log(
		` clock: ${best.n} of ${links.length} requests have a handshake within ${JITTER_MS} ms, ${next.n} with the next best offset`,
	);
	// Next to the slot limit a few connects in 100 go out late or twice.
	// Links opened at an even pace fit many offsets by chance, but only in part.
	if (best.n < links.length * 0.9 || best.n - next.n < links.length * 0.15)
		throw new Error("the clocks do not match");
	return best.offset;
}

// All handshakes but the ones sent again were within 0.6 ms of the median.
export const JITTER_MS = 1;
