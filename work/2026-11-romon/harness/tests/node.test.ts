import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Node, SEGMENT, type Segment, Stream } from "../node.ts";
import type { Pass, Wire } from "../wire.ts";

const lines = (path: string) =>
	readFileSync(join(import.meta.dir, "../../../..", path), "utf8")
		.split("\n")
		.filter(Boolean)
		.map((l) => JSON.parse(l) as Record<string, string>);
function offline() {
	const sent: Buffer[] = [];
	const wire = {
		onFrame: (() => true) as Pass,
		send: (_: string, ...frames: Buffer[]) => sent.push(...frames),
	};
	const node = new Node(
		wire as unknown as Wire,
		Buffer.from("0249e8472cdd", "hex"),
	);
	return { node, wire, sent };
}

test("a request to everyone is answered like a router does, and passed on", () => {
	const [, request, reply] = lines("fixtures/romon/7.25.3-discovery.jsonl").map(
		(l) => Buffer.from(l["frameHex"] ?? "", "hex"),
	);
	const { node, wire, sent } = offline();
	expect(wire.onFrame("b", request as Buffer, 0)).toBe(true);
	const ours = sent[0] as Buffer;
	expect(ours.readUInt16BE(16)).toBe(ours.length);
	// Up to our own route entry only the router that answers differs.
	const router = (reply as Buffer).subarray(48, 54).toString("hex");
	const own = node.id.toString("hex");
	const upTo = (b: Buffer) => b.subarray(42, 62 + 36 + 2 + 6).toString("hex");
	expect(upTo(ours)).toBe(upTo(reply as Buffer).replaceAll(router, own));
});

test("a segment in pieces is joined, in any order and with one twice", () => {
	const frames = lines("work/2026-11-romon/proof/r6-stream/step-r6-size.jsonl")
		.filter((l) => l["scene"]?.endsWith("MTU 600"))
		.map((l) => Buffer.from(l["frameHex"] ?? "", "hex"));
	expect(frames.length).toBe(3);
	for (const order of [
		[0, 1, 2],
		[2, 0, 1],
		[1, 2, 0],
		// A piece that comes twice.
		[0, 0, 1, 2],
		[1, 2, 2, 0],
	]) {
		const { node, wire } = offline();
		const got: Segment[] = [];
		node.onSegment = (s) => got.push(s);
		for (const i of order) {
			const f = Buffer.from(frames[i] as Buffer);
			node.id.copy(f, 0);
			expect(wire.onFrame("b", f, 0)).toBe(false);
		}
		expect(got.map((s) => [s.type, s.data.length, s.frames])).toEqual([
			[SEGMENT.DATA, 1300, 3],
		]);
	}
});

test("two nodes share a wire, and one can accept a connect of its router", () => {
	const sent: Array<[string, Buffer]> = [];
	const wire = {
		onFrame: (() => true) as Pass,
		send: (to: string, frame: Buffer) => sent.push([to, frame]),
	} as unknown as Wire;
	const routers = ["0249e8472cdd", "0249e8472cde"].map((x) =>
		Buffer.from(x, "hex"),
	);
	const a = new Node(wire, routers[0] as Buffer, "a");
	const b = new Node(wire, routers[1] as Buffer);
	const got: Array<[string, Segment]> = [];
	a.onSegment = (s) => got.push(["a", s]);
	b.onSegment = (s) => got.push(["b", s]);

	// What the router at each end would send: our own frame, turned around.
	const from = (node: Node, type: number, seq: number) => {
		node.segment(4, 30_001, type, seq, 0);
		const [, frame] = sent.pop() as [string, Buffer];
		const turned = Buffer.from(frame);
		node.id.copy(turned, 0);
		turned.writeUInt16BE(30_001, 70);
		turned.writeUInt16BE(4, 72);
		return turned;
	};
	const connect = from(a, SEGMENT.CONNECT, 0xfffffff0);
	expect(wire.onFrame("a", connect, 0)).toBe(false);
	expect(wire.onFrame("b", from(b, SEGMENT.DATA, 7), 0)).toBe(false);
	expect(got.map(([node, s]) => [node, s.type, s.seq])).toEqual([
		["a", SEGMENT.CONNECT, 0xfffffff0],
		["b", SEGMENT.DATA, 7],
	]);

	const s = new Stream(a, 30_001, 4, 5);
	s.accept((got[0] as [string, Segment])[1]);
	s.ack(Buffer.from("0000000a00000014", "hex"));
	expect(
		sent.map(([to, f]) => [
			to,
			f[74],
			f.readUInt32BE(76),
			f.readUInt32BE(80),
			f.subarray(84).toString("hex"),
		]),
	).toEqual([
		["a", SEGMENT.ACCEPT, 5, 0xfffffff0, ""],
		["a", SEGMENT.ACK, 0, 0xfffffff0, "0000000a00000014"],
	]);
});
