// cspell:ignore srtt resends
// How a router resends, holds back, closes and cuts a stream.
//
// Schema under test: profiles/romon/profile.yaml, `stream` and `datagrams`.
// The fixture is from R6 on 7.25.3: a target, and a RoMON node of our own that
// withheld acks and sent what a router would not.

import { describe, expect, test } from "bun:test";
import {
	decodeFrame,
	decodeWhole,
	namedRecords,
	physical,
	profile,
	readFixture,
	type Struct,
} from "./romon-frames";

interface EngineRecord {
	scene: string;
	from: "node" | "target";
	tMs: number;
	frameHex: string;
}
const { stream, datagrams } = profile;
const records = readFixture<EngineRecord>(
	"fixtures/romon/7.25.3-stream-engine.jsonl",
).records;
const isPiece = (r: EngineRecord) => r.scene.startsWith("a segment of 1300");

const segments = records
	.filter((r) => !isPiece(r))
	.map((r) => {
		const { body } = decodeFrame(r.frameHex);
		const s = decodeWhole(
			"segment",
			new Uint8Array(Buffer.from(body["payload"] as string, "hex")),
		);
		const type = profile["segment-types"][String(s["type"])];
		const data = Buffer.from(s["data"] as string, "hex");
		return {
			...r,
			type: type?.name ?? "unknown",
			sequence: s["sequence"] as number,
			acknowledgement: s["acknowledgement"] as number,
			length: data.length,
			ranges: (type?.data
				? decodeWhole(type.data, new Uint8Array(data))["ranges"]
				: []) as Struct[],
		};
	});
type Segment = (typeof segments)[number];
const scene = (name: string) => {
	const rows = segments.filter((s) => s.scene === name);
	if (!rows.length) throw new Error(`no scene ${name}`);
	return rows;
};
const sent = (rows: Segment[], from: string, type: string) =>
	rows.filter((r) => r.from === from && r.type === type);
const gaps = (rows: Segment[]) =>
	rows.slice(1).map((r, i) => r.tMs - (rows[i]?.tMs ?? 0));
const near = (seen: number[], wanted: number[], ms: number) => {
	expect(seen.length).toBe(wanted.length);
	for (const [i, want] of wanted.entries())
		expect(Math.abs((seen[i] ?? 0) - want)).toBeLessThan(ms);
};
/** Timers of a VM, seen through two processes on the host. */
const LATE = 40;

describe("romon stream: trying again", () => {
	const { sends, "every-ms": every } = stream["setup-and-close"];
	test("an accept and a close without an answer", () => {
		for (const [name, type] of [
			["an accept that is not acknowledged", "accept"],
			["the target closes and gets no answer", "close"],
		] as const) {
			const rows = sent(scene(name), "target", type);
			near(gaps(rows), Array(sends - 1).fill(every), LATE);
			expect(scene(name).at(-1)?.type).toBe("reset");
		}
	});

	// Our reading of the two rules. Another text needs another function.
	expect(stream.resend["wait-after-send-n"]).toBe(
		"1.5 * srtt * 2^n, rounded up to 10 ms, and 10 ms more; at most 1000 ms",
	);
	expect(stream.resend["srtt-update"]).toBe(
		"with each acknowledged segment: srtt += (ms from its first send to the ack - srtt) / 16",
	);
	const wait = (srtt: number, n: number) =>
		Math.min(1000, Math.ceil((1.5 * srtt * 2 ** n) / 10) * 10 + 10);
	const first = stream.resend["srtt-at-first-ms"];
	const waits = (srtt: number) =>
		Array.from({ length: stream.resend.sends - 1 }, (_, n) => wait(srtt, n));

	test("data that no ack covers, without any sample", () => {
		const rows = sent(
			scene("data that is never acknowledged"),
			"target",
			"data",
		);
		expect(new Set(rows.map((r) => r.sequence)).size).toBe(1);
		near(gaps(rows), waits(first), LATE);
	});

	test("the same after one segment that was acknowledged late", () => {
		const all = scene("the first data acknowledged after 300 ms");
		const data = sent(all, "target", "data");
		const greeting = data.filter((r) => r.sequence === data[0]?.sequence);
		const ack = sent(all, "node", "ack").find(
			(r) => r.acknowledgement !== data[0]?.sequence,
		);
		const sample = (ack?.tMs ?? 0) - (greeting[0]?.tMs ?? 0);
		expect(sample).toBeGreaterThan(290);
		const rest = data.filter((r) => r.sequence !== data[0]?.sequence);
		near(gaps(rest), waits(first + (sample - first) / 16), LATE);
	});
});

describe("romon stream: what the target does with data", () => {
	test("keeps it up to receive-ahead past the next byte, and not further", () => {
		const limit = stream.limits["receive-ahead"];
		for (const offset of [limit - 1, limit, limit + 1, 80_000]) {
			const all = scene(`data ${offset} past the next byte`);
			const at = all.findIndex((r) => r.from === "node" && r.type === "data");
			const answer = all.slice(at + 1).filter((r) => r.type === "ack");
			expect(answer.map((r) => r.ranges.length)).toEqual(
				offset <= limit ? [1] : [],
			);
		}
	});

	test("names the runs nearest to the next byte, and drops one that overlaps", () => {
		const all = scene("runs of data that are not in order");
		const kept: Array<[number, number]> = [];
		const base = all.find(
			(x) => x.type === "ack" && x.from === "node",
		)?.sequence;
		let dropped = 0;
		let compared = 0;
		for (const [i, r] of all.entries()) {
			if (r.from !== "node" || r.type !== "data") continue;
			const next = all.find((x) => x.type === "ack" && x.from === "target");
			const start = r.sequence - (next?.acknowledgement ?? 0);
			const end = start + r.length;
			const known = kept.some(([a, b]) => start >= a && end <= b);
			if (!known && kept.some(([a, b]) => start > a && start < b)) {
				// Nothing comes before our next data segment.
				expect(all[i + 1]?.from).toBe("node");
				dropped++;
				continue;
			}
			if (r.length > 0 && !known) kept.push([start, end]);
			kept.sort(([a], [b]) => a - b);
			for (let k = kept.length - 1; k > 0; k--)
				if (kept[k - 1]?.[1] === kept[k]?.[0]) {
					(kept[k - 1] as [number, number])[1] = kept[k]?.[1] ?? 0;
					kept.splice(k, 1);
				}
			// Of five that were sent at once the acks come after all of them.
			if (all[i + 1]?.from === "node") continue;
			const later = all.slice(i + 1);
			const until = later.findIndex((x) => x.from === "node");
			const answers = later.slice(0, until < 0 ? undefined : until);
			for (const answer of answers.filter((x) => x.ranges.length > 0)) {
				compared++;
				// The gap in front stays, so the number does too.
				expect(answer.acknowledgement).toBe(base as number);
				expect(
					answer.ranges.map((x) =>
						[x["start"], x["end"]].map(
							(n) => (n as number) - answer.acknowledgement,
						),
					),
				).toEqual(kept.slice(0, stream["ack-ranges"].max));
			}
		}
		expect(dropped).toBe(1);
		// Ten runs, one again, the join, one without data, and five at once.
		expect(compared).toBe(18);
	});

	test("answers a close for 3 s, then with a reset", () => {
		const all = scene("we close, again and again");
		const ours = sent(all, "node", "close");
		const answers = all.filter(
			(r) => r.from === "target" && ["close", "reset"].includes(r.type),
		);
		expect(answers.length).toBe(ours.length);
		for (const [i, a] of answers.entries()) {
			const late = (ours[i]?.tMs ?? 0) - (ours[0]?.tMs ?? 0);
			expect(a.type).toBe(late < 3000 ? "close" : "reset");
		}
		expect(new Set(answers.map((a) => a.type)).size).toBe(2);
	});

	test("ends a stream on a reset whose numbers fit nothing", () => {
		const all = scene("a reset with numbers that fit nothing");
		const [forged, asked, reset] = all.slice(-3);
		const [connect, accept] = all;
		expect([forged?.from, forged?.type]).toEqual(["node", "reset"]);
		expect([asked?.type, reset?.type]).toEqual(["ack", "reset"]);
		// Neither the first numbers of the two ends nor the current ones.
		const fits = [connect, accept, asked].flatMap((r) => [
			r?.sequence,
			r?.acknowledgement,
		]);
		for (const n of [forged?.sequence, forged?.acknowledgement])
			expect(fits).not.toContain(n);
		for (const n of ["sequence", "acknowledgement"] as const)
			expect(reset?.[n]).toBe(asked?.[n] as number);
	});
});

test("a segment that does not fit the MTU goes in pieces", () => {
	const { "path-mtu-less": less, "never-below": least } =
		stream["segment-size"];
	for (const mtu of [1369, 600]) {
		const frames = records
			.filter((r) => isPiece(r) && r.scene.endsWith(` ${mtu}`))
			.map((r) => ({
				size: r.frameHex.length / 2,
				body: decodeFrame(r.frameHex).body,
			}));
		expect(Math.max(least, mtu - (less["1"] ?? 0))).toBe(least);
		expect(new Set(frames.map((f) => f.body["datagram-id"])).size).toBe(1);
		let end = 0;
		for (const [i, { size, body }] of frames.entries()) {
			const word = body["piece"] as number;
			expect(word & physical.piece.bits.offset).toBe(end);
			expect((word & physical.piece.bits.last) !== 0).toBe(
				i === frames.length - 1,
			);
			// The MTU does not count the Ethernet header.
			expect(size).toBeLessThanOrEqual(mtu + 14);
			const ports = i === 0 ? 4 : 0;
			const bytes = (body["payload"] as string).length / 2 + ports;
			if (i < frames.length - 1)
				expect(bytes % datagrams.receive.limits["piece-multiple-of"]).toBe(0);
			end += bytes;
		}
		// Ports and the head of the segment.
		expect(end).toBe(least + 4 + 10);
	}
});

test("the longest segment is the MTU of the route entry less the overhead", () => {
	const told = readFixture<{ frameHex: string }>(
		"fixtures/romon/7.25.3-discovery.jsonl",
	).records.flatMap((r) =>
		namedRecords(decodeFrame(r.frameHex).body)
			.filter((x) => x.name === "route")
			.flatMap(({ value }) => [
				(value as Struct)["a-mtu"],
				(value as Struct)["b-mtu"],
			]),
	);
	// 0 on a side that is not there.
	expect(new Set(told)).toEqual(new Set([0, 1500]));
	const lengths = readFixture<{ frameHex: string }>(
		"fixtures/romon/7.25.3-stream-acks.jsonl",
	).records.map((r) => {
		const payload = decodeFrame(r.frameHex).body["payload"] as string;
		const s = decodeWhole(
			"segment",
			new Uint8Array(Buffer.from(payload, "hex")),
		);
		return (s["data"] as string).length / 2;
	});
	const less = stream["segment-size"]["path-mtu-less"]["1"] ?? 0;
	expect(Math.max(...lengths)).toBe(1500 - less);
});
