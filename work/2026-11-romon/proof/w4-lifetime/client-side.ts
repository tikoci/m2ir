/**
 * The client's side of the W4 links, and its clock against the capture's. Read
 * from transcripts, offline; used by ends.ts and late-login.ts.
 */
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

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
const [TO, FROM, ID, ERROR] = ["0xff0001", "0xff0002", "0xff0006", "0xff0008"];
/** What the reads of w4.ts part late waited for. */
const WAITED_MS = 3000;
/**
 * Each request sent to a link after its reply, under whichever low byte, and how
 * it went in the time the script waited.
 */
export function requestsTo(messages: readonly Message[], link: Link) {
	const pathOf = (m: Message, key: string) => JSON.stringify(get(m, key));
	const sent = messages.filter(
		(m) =>
			m.direction === "tx" &&
			((get(m, TO) as number[])[1] ?? 0) >> 8 === link.id >> 8,
	);
	const inTime = (tx: Message, m: Message) =>
		m.direction === "rx" &&
		m.session === tx.session &&
		m.at >= tx.at &&
		m.at <= tx.at + WAITED_MS;
	const byId = (tx: Message) =>
		messages.find((m) => inTime(tx, m) && get(m, ID) === get(tx, ID));
	return sent.map((tx) => {
		// A link id nobody has is refused without the request id.
		const noId = messages.find(
			(m) =>
				inTime(tx, m) &&
				get(m, ID) === undefined &&
				get(m, ERROR) !== undefined &&
				pathOf(m, FROM) === pathOf(tx, TO),
		);
		const rivals = sent.filter(
			(o) =>
				o !== tx &&
				noId &&
				pathOf(o, TO) === pathOf(tx, TO) &&
				inTime(o, noId) &&
				!byId(o),
		);
		const reply = byId(tx) ?? noId;
		let outcome = "no answer";
		if (reply) outcome = get(reply, ERROR) === undefined ? "ok" : "refused";
		if (reply === noId && rivals.length > 0) outcome = "unclear";
		return {
			id: `0x${((get(tx, TO) as number[])[1] ?? 0).toString(16)}`,
			"sent, ms after the reply": tx.at - link.answered,
			outcome,
			"after ms": reply ? reply.at - tx.at : null,
		};
	});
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
 * What to add to the client's clock to get the capture's, in ms. Every pair of
 * a request and a handshake votes for the offset between them; the offsets with
 * most votes are centered on the median and scored. The right one puts a
 * handshake within JITTER_MS of almost every request, any other only some by
 * chance. No order or count of links goes into it.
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
	const votes = new Map<number, number>();
	for (const t of opened)
		for (const a of asked) {
			const offset = Math.round(t - a);
			votes.set(offset, (votes.get(offset) ?? 0) + 1);
		}
	const scored = [...votes]
		.sort((a, b) => b[1] - a[1])
		.slice(0, 200)
		.map(([offset]) => offset)
		.map((first) => {
			const near = gaps(first, 3 * JITTER_MS);
			const offset = first + (near[near.length >> 1] ?? 0);
			return { offset, n: gaps(offset, JITTER_MS).length };
		})
		.sort((a, b) => b.n - a.n);
	const best = scored[0] ?? { offset: 0, n: 0 };
	const next = scored.find(
		(x) => Math.abs(x.offset - best.offset) > 3 * JITTER_MS,
	);
	console.log(
		` clock: ${best.n} of ${links.length} requests have a handshake within ${JITTER_MS} ms, ${next?.n} with the next best offset`,
	);
	// Next to the slot limit a few connects in 100 go out late or twice.
	// Links opened at an even pace fit many offsets by chance, but only in part.
	if (best.n < links.length * 0.9 || best.n - (next?.n ?? 0) < links.length * 0.15)
		throw new Error("the clocks do not match");
	return best.offset;
}

// All handshakes but the ones sent again were within 0.6 ms of the median.
export const JITTER_MS = 1;
