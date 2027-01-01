// cspell:ignore ROSSSH
// RoMON ping, SSH and datagrams in pieces.
//
// Schema under test: physical/romon.yaml `data` and `piece`,
// profiles/romon/profile.yaml `datagrams` and `ports`. The frames come from the
// S1 and R5 lab on 7.25.3.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
	decodeFrame,
	decodeWhole,
	physical,
	profile,
	readFixture,
	repoPath,
	type Struct,
} from "./romon-frames";

interface Row {
	case?: string;
	direction: "tx" | "rx";
	frameHex: string;
}
const portOf = (name: string) =>
	Number(Object.entries(profile.ports).find(([, p]) => p.name === name)?.[0]);
const { bits } = physical.piece;

interface Piece {
	direction: "tx" | "rx";
	id: number;
	isPiece: boolean;
	last: boolean;
	offset: number;
	/** Present in a whole datagram and in a first piece. */
	ports: [number, number] | null;
	payload: Buffer;
	/** The datagram's bytes in this frame, ports included. */
	bytes: number;
}
function piece({
	direction,
	frameHex,
}: Pick<Row, "direction" | "frameHex">): Piece {
	const { body } = decodeFrame(frameHex);
	const word = body["piece"] as number;
	const source = body["source-port"] as number | undefined;
	const payload = Buffer.from(body["payload"] as string, "hex");
	return {
		direction,
		id: body["datagram-id"] as number,
		isPiece: (word & bits["is-piece"]) !== 0,
		last: (word & bits.last) !== 0,
		offset: word & bits.offset,
		ports:
			source === undefined
				? null
				: [source, body["destination-port"] as number],
		payload,
		bytes: payload.length + (source === undefined ? 0 : 4),
	};
}

const pings = readFixture<Row>("fixtures/romon/7.25.3-ping.jsonl").records;
const pingOf = (name: string) => {
	const rows = pings.filter((r) => r.case === name).map(piece);
	if (!rows.length) throw new Error(`no case ${name}`);
	return rows;
};

describe("romon ping", () => {
	test("counts from 1 in a u32, then zeros, and comes back the same", () => {
		for (const [name, size, count] of [
			["3 of the default size", 32, 3],
			["size 4", 4, 1],
			["size 5", 5, 1],
		] as const) {
			const rows = pingOf(name);
			expect(rows.map((r) => r.direction)).toEqual(
				Array.from({ length: count }, () => ["tx", "rx"] as const).flat(),
			);
			const own = rows[0]?.ports?.[0] ?? 0;
			rows.forEach((r, i) => {
				expect(r.ports).toEqual(
					r.direction === "tx" ? [own, portOf("ping")] : [portOf("ping"), own],
				);
				const expected = Buffer.alloc(size);
				expected.writeUInt32BE(Math.floor(i / 2) + 1);
				expect(r.payload.equals(expected)).toBe(true);
			});
		}
	});

	test("a whole datagram has no id and no piece bits", () => {
		const whole = pings.filter((r) => r.case !== "size 3000").map(piece);
		expect(whole.length).toBe(10);
		for (const r of whole)
			expect([r.id, r.isPiece, r.last, r.offset]).toEqual([0, false, false, 0]);
	});

	test("a large one goes in pieces that join to the whole", () => {
		const rows = pingOf("size 3000");
		const size = profile.datagrams.sent["piece-bytes"];
		const total = 3000 + 4;
		expect(total).toBeGreaterThan(profile.datagrams.sent["whole-up-to"]);
		for (const direction of ["tx", "rx"] as const) {
			const of = rows.filter((r) => r.direction === direction);
			expect(of.map((r) => [r.offset, r.bytes, r.isPiece, r.last])).toEqual([
				[0, size, true, false],
				[size, size, true, false],
				[2 * size, total - 2 * size, true, true],
			]);
			expect(new Set(of.map((r) => r.id)).size).toBe(1);
			expect(of.map((r) => r.ports !== null)).toEqual([true, false, false]);
			const joined = Buffer.concat(of.map((r) => r.payload));
			const expected = Buffer.alloc(3000);
			expected.writeUInt32BE(1);
			expect(joined.equals(expected)).toBe(true);
		}
	});

	// The offsets of the fixture use few bits, so the masks are pinned here.
	test("the piece word has three separate masks, and ports go by the offset", () => {
		expect(bits).toEqual({ "is-piece": 0x0001, last: 0x0002, offset: 0xfff8 });
		for (const name of ["source-port", "destination-port"]) {
			const item = physical.structure["data"]?.seq.find((i) => i.name === name);
			expect(item?.["present-when"]).toEqual({
				field: "piece",
				mask: bits.offset,
				equals: 0,
			});
		}
	});

	test("a router cuts a ping that is one byte too long for a whole frame", () => {
		interface Sent {
			from: string;
			bytes: number;
			offset: number;
			flags: number;
		}
		const { cases } = JSON.parse(
			readFileSync(
				repoPath("work/2026-11-romon/proof/r5-ping/control-ask.json"),
				"utf8",
			),
		) as { cases: { case: string; frames: Sent[] }[] };
		const head = (pings[0]?.frameHex.length ?? 0) / 2 - (32 + 4);
		const { "whole-up-to": whole, "piece-bytes": cut } = profile.datagrams.sent;
		const sent = (bytes: number, from: string) =>
			cases
				.find((c) => c.case === `size ${bytes - 4}`)
				?.frames.filter((f) => f.from === from)
				.map((f) => [f.bytes - head, f.offset, f.flags]);
		const flag = bits["is-piece"];
		for (const from of ["agent", "target"]) {
			expect(sent(whole, from)).toEqual([[whole, 0, 0]]);
			expect(sent(whole + 1, from)).toEqual([
				[cut, 0, flag],
				[whole + 1 - cut, cut, flag | bits.last],
			]);
		}
	});
});

describe("romon ssh", () => {
	const rows = readFixture<Row>(
		"fixtures/romon/7.25.3-ssh-stream.jsonl",
	).records.map((r) => {
		const p = piece(r);
		const s: Struct = decodeWhole("segment", new Uint8Array(p.payload));
		return {
			...p,
			type: profile["segment-types"][String(s["type"])]?.name,
			sequence: s["sequence"] as number,
			acknowledgement: s["acknowledgement"] as number,
			data: Buffer.from(s["data"] as string, "hex"),
		};
	});

	test("the agent opens port 3, and both sides name themselves first", () => {
		const own = rows[0]?.ports?.[0] ?? 0;
		for (const r of rows)
			expect(r.ports).toEqual(
				r.direction === "tx" ? [own, portOf("ssh")] : [portOf("ssh"), own],
			);
		expect(rows.slice(0, 3).map((r) => `${r.direction} ${r.type}`)).toEqual([
			"tx connect",
			"rx accept",
			"tx ack",
		]);
		for (const direction of ["tx", "rx"]) {
			const first = rows.find(
				(r) => r.direction === direction && r.type === "data",
			);
			expect(first?.data.toString("latin1")).toBe("SSH-2.0-ROSSSH\r\n");
		}
	});

	test("its segments count like those of port 4, to the last byte", () => {
		const first = { tx: rows[0]?.sequence ?? 0, rx: rows[1]?.sequence ?? 0 };
		const next = { ...first };
		const closes: string[] = [];
		for (const r of rows) {
			const other = r.direction === "tx" ? "rx" : "tx";
			if (r.type === "data") {
				expect(r.sequence).toBe(next[r.direction]);
				next[r.direction] += r.data.length;
			}
			if (r.type === "close") {
				expect([r.sequence, r.acknowledgement]).toEqual([
					first[r.direction],
					first[other],
				]);
				closes.push(r.direction);
			} else if (r.type !== "connect")
				expect(r.acknowledgement).toBeLessThanOrEqual(next[other]);
		}
		expect(closes).toEqual(["tx", "rx"]);
		for (const direction of ["tx", "rx"] as const) {
			const other = direction === "tx" ? "rx" : "tx";
			const acks = rows.filter(
				(r) => r.direction === direction && r.type === "ack",
			);
			expect(acks.at(-1)?.acknowledgement).toBe(next[other]);
		}
	});
});
