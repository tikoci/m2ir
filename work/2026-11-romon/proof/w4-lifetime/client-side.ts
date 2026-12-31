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
export function linksOf(transcript: string): Link[] {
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
		const link = get(m, "0xfe0001");
		if (connect && typeof link === "number") {
			links.set(link, {
				id: link,
				note: connect.note ?? "",
				asked: connect.at,
				answered: m.at,
				loggedIn: get(m, "0x000006") === true,
				reply: m.decode,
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
 * What to add to the client's clock to get the capture's, in ms. Every handshake
 * is tried as that of the first link, then centered on the median, as the first
 * one may itself be a little off. The right one puts a handshake within
 * JITTER_MS of almost every request, any other only some by chance. No order or
 * count of links goes into it.
 */
export function clockOffset(
	handshakes: readonly number[],
	links: readonly Link[],
): number {
	const opened = [...handshakes].sort((a, b) => a - b);
	const asked = links.map((l) => l.asked).sort((a, b) => a - b);
	/** From each request to the first handshake within `reach` ms of it. */
	const gaps = (offset: number, reach: number) => {
		const found: number[] = [];
		let i = 0;
		for (const t of asked) {
			while ((opened[i] ?? Infinity) < t + offset - reach) i++;
			const gap = (opened[i] ?? Infinity) - t - offset;
			if (gap <= reach) found.push(gap);
		}
		return found.sort((a, b) => a - b);
	};
	const scored = opened
		.map((t) => {
			const first = t - (asked[0] ?? 0);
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
	if (best.n < links.length * 0.9 || (next?.n ?? 0) > links.length * 0.75)
		throw new Error("the clocks do not match");
	return best.offset;
}

// All handshakes but the ones sent again were within 0.6 ms of the median.
export const JITTER_MS = 1;
