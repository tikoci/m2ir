// cspell:ignore acking
/**
 * A RoMON node of our own on a lab link, written from physical/romon.yaml and
 * profiles/romon. It answers discovery like a router and sends and gets
 * datagrams and stream segments. It acknowledges nothing by itself: what to
 * answer, and when, is up to the caller.
 */
import { randomBytes } from "node:crypto";
import type { End, Wire } from "./wire.ts";

const MULTICAST = Buffer.from("0180c20088bf", "hex");
const ANYONE = Buffer.alloc(6, 0xff);
const [REQUEST, REPLY, DATA] = [1, 2, 3];
const [BODY, HOPS, PORTS] = [42, 62, 70];
const ROUTE = 1;
/** The number our node gives its only interface. */
const INTERFACE = 7;
export const SEGMENT = {
	CONNECT: 0,
	ACCEPT: 1,
	DATA: 2,
	ACK: 3,
	CLOSE: 4,
	RESET: 5,
} as const;

export interface Segment {
	ms: number;
	from: number;
	to: number;
	type: number;
	seq: number;
	ack: number;
	data: Buffer;
	/** How many data frames it came in. */
	frames: number;
}
export interface Datagram {
	ms: number;
	from: number;
	to: number;
	payload: Buffer;
	frames: number;
}
const record = (tag: number, value: Buffer) =>
	Buffer.concat([Buffer.from([tag, value.length]), value]);

export class Node {
	readonly id = Buffer.concat([
		Buffer.from("029999", "hex"),
		randomBytes(2),
		Buffer.from([1]),
	]);
	readonly datagrams: Datagram[] = [];
	/** Every whole frame for this node, in the order it came. */
	readonly frames: Array<{ ms: number; frame: Buffer }> = [];
	/** Those and our own, on one clock: when we got or sent each. */
	readonly log: Array<{ at: number; own: boolean; frame: Buffer }> = [];
	/** When the peer asked everyone, at the multicast address. */
	readonly floods: number[] = [];
	/** The MTU and cost of our side of the link, as discovery tells them. */
	mtu = 1500;
	cost = 100;
	/** Called for each segment as it comes. */
	onSegment: (s: Segment) => void = () => {};
	readonly #pieces = new Map<
		number,
		Array<{ at: number; last: boolean; data: Buffer }>
	>();

	/**
	 * `peer` is the RoMON id and the MAC of the router at `end` of the wire. Two
	 * nodes can share a wire: a frame that is not for one goes to the other.
	 */
	constructor(
		readonly wire: Wire,
		readonly peer: Buffer,
		readonly end: End = "b",
	) {
		const other = wire.onFrame;
		wire.onFrame = (from, frame, ms) => {
			if (from !== end || frame.readUInt16BE(12) !== 0x88bf)
				return other(from, frame, ms);
			const to = frame.subarray(0, 6);
			if (to.equals(this.id)) {
				this.#take(frame, ms);
				return false;
			}
			if (to.equals(MULTICAST) && frame[14] === REQUEST) {
				this.floods.push(ms);
				this.#answer(frame);
			}
			return other(from, frame, ms);
		};
	}
	#header(to: Buffer, type: number, body: Buffer): Buffer {
		const h = Buffer.alloc(BODY);
		to.copy(h, 0);
		this.id.copy(h, 6);
		h.writeUInt16BE(0x88bf, 12);
		h[14] = type;
		h.writeUInt16BE(BODY + body.length, 16);
		return Buffer.concat([h, body]);
	}
	#send(frame: Buffer): void {
		this.log.push({ at: performance.now(), own: true, frame });
		this.wire.send(this.end, frame);
	}
	#take(frame: Buffer, ms: number): void {
		this.frames.push({ ms, frame });
		this.log.push({ at: performance.now(), own: false, frame });
		if (frame[14] === REQUEST) this.#answer(frame);
		if (frame[14] !== DATA) return;
		const [id, word] = [frame.readUInt16BE(56), frame.readUInt16BE(58)];
		const part = {
			at: word & 0xfff8,
			last: (word & 2) !== 0,
			data: frame.subarray(PORTS),
		};
		if ((word & 1) === 0) {
			this.#deliver(part.data, ms, 1);
			return;
		}
		const had = this.#pieces.get(id) ?? [];
		if (had.some((p) => p.at === part.at)) return;
		const parts = [...had, part].sort((a, b) => a.at - b.at);
		this.#pieces.set(id, parts);
		let end = 0;
		for (const p of parts) {
			if (p.at !== end) return;
			end += p.data.length;
		}
		if (!parts.at(-1)?.last) return;
		this.#pieces.delete(id);
		this.#deliver(Buffer.concat(parts.map((p) => p.data)), ms, parts.length);
	}
	#deliver(d: Buffer, ms: number, frames: number): void {
		const [from, to, payload] = [
			d.readUInt16BE(0),
			d.readUInt16BE(2),
			d.subarray(4),
		];
		this.datagrams.push({ ms, from, to, payload, frames });
		if (payload.length >= 10)
			this.onSegment({
				...{ ms, from, to, frames, type: payload[0] ?? -1 },
				...{ seq: payload.readUInt32BE(2), ack: payload.readUInt32BE(6) },
				data: payload.subarray(10),
			});
	}
	/** One side of a route entry: interface, MTU, cost, MAC. */
	#side(): Buffer {
		const b = Buffer.alloc(14);
		b.writeUInt32BE(INTERFACE, 0);
		b.writeUInt16BE(this.mtu, 4);
		b.writeUInt16BE(this.cost, 6);
		this.id.copy(b, 8);
		return b;
	}
	#answer(request: Buffer): void {
		const sought = request.subarray(48, 54);
		if (!sought.equals(ANYONE) && !sought.equals(this.id)) return;
		const body = Buffer.from(request.subarray(BODY, request.readUInt16BE(16)));
		this.id.copy(body, 6);
		if ((body[12] ?? 0) > 0) {
			// The hop was addressed to us: write who it came from over it.
			body.writeUInt32BE(INTERFACE, HOPS - BODY);
			request.copy(body, HOPS - BODY + 4, 6, 12);
		}
		const own = Buffer.concat([this.id, this.#side(), Buffer.alloc(14)]);
		this.#send(
			this.#header(
				request.subarray(6, 12),
				REPLY,
				Buffer.concat([
					body,
					record(ROUTE, own),
					record(3, Buffer.from("m2ir-node")),
				]),
			),
		);
	}
	/** One data frame: a whole datagram, or a piece with its word and id. */
	dataFrame(data: Buffer, piece = 0, id = 0): Buffer {
		const body = Buffer.alloc(PORTS - BODY);
		this.id.copy(body, 0);
		this.peer.copy(body, 6);
		body[12] = 1;
		body.writeUInt16BE(id, 14);
		body.writeUInt16BE(piece, 16);
		body.writeUInt32BE(INTERFACE, 18);
		this.peer.copy(body, 22);
		return this.#header(this.peer, DATA, Buffer.concat([body, data]));
	}
	static ports(from: number, to: number, payload: Buffer): Buffer {
		const p = Buffer.alloc(4);
		p.writeUInt16BE(from, 0);
		p.writeUInt16BE(to, 2);
		return Buffer.concat([p, payload]);
	}
	datagram(from: number, to: number, payload: Buffer): void {
		this.#send(this.dataFrame(Node.ports(from, to, payload)));
	}
	frame(frame: Buffer): void {
		this.#send(frame);
	}
	segment(
		from: number,
		to: number,
		type: number,
		seq: number,
		ack: number,
		data: Buffer = Buffer.alloc(0),
	): void {
		const head = Buffer.alloc(10);
		head[0] = type;
		head.writeUInt32BE(seq >>> 0, 2);
		head.writeUInt32BE(ack >>> 0, 6);
		this.datagram(from, to, Buffer.concat([head, data]));
	}
}

/**
 * Our end of one stream to a service of the peer. It answers when told to. With
 * a `port` of ours and the peer's in place of the service it is the other end,
 * see `accept`.
 */
export class Stream {
	static #next = 20_000 + (randomBytes(2).readUInt16BE(0) % 10_000);
	/** Our next byte, the peer's first number, and the next one we expect. */
	next: number;
	peerFirst = 0;
	expected = 0;
	readonly got: Segment[] = [];
	onData: (data: Buffer) => void = () => {};
	onEnd: (by: string) => void = () => {};
	/** Data that came before the bytes in front of it, by its first number. */
	readonly #early = new Map<number, Buffer>();
	/** When false, data is taken but not acknowledged, until `ack` is called. */
	acking = true;
	/** The number we last acknowledged: our data segments carry it too. */
	#told = 0;
	#ended = false;

	constructor(
		readonly node: Node,
		readonly service: number,
		readonly port = Stream.#next++,
		readonly first = randomBytes(4).readUInt32BE(0),
	) {
		this.next = first;
	}
	send(type: number, seq = 0, ack = this.#told, data?: Buffer): void {
		this.node.segment(this.port, this.service, type, seq, ack, data);
	}
	take(s: Segment): void {
		this.got.push(s);
		if (s.type === SEGMENT.DATA) {
			this.#early.set(s.seq, s.data);
			for (let d = this.#early.get(this.expected); d?.length; ) {
				this.#early.delete(this.expected);
				this.expected = (this.expected + d.length) >>> 0;
				this.onData(d);
				d = this.#early.get(this.expected);
			}
		}
		if (s.type === SEGMENT.DATA && this.acking) this.ack();
		const over = s.type === SEGMENT.CLOSE || s.type === SEGMENT.RESET;
		if (!over || this.#ended) return;
		this.#ended = true;
		this.onEnd(s.type === SEGMENT.CLOSE ? "close" : "reset");
	}
	/** Acknowledge all that came. `ranges` is the data of such a segment. */
	ack(ranges?: Buffer): void {
		this.#told = this.expected;
		this.send(SEGMENT.ACK, 0, undefined, ranges);
	}
	/** Send data as the next bytes of ours. */
	write(data: Buffer): void {
		for (let i = 0; i < data.length; i += 1300) {
			const part = data.subarray(i, i + 1300);
			this.send(SEGMENT.DATA, this.next, undefined, part);
			this.next = (this.next + part.length) >>> 0;
		}
	}
	close(): void {
		this.send(SEGMENT.CLOSE, this.first, this.peerFirst);
	}
	of(...types: number[]): Segment[] {
		return this.got.filter((s) => types.includes(s.type));
	}
	async until(done: (s: Stream) => boolean, maxMs: number): Promise<boolean> {
		const end = performance.now() + maxMs;
		while (!done(this)) {
			if (performance.now() > end) return false;
			await Bun.sleep(1);
		}
		return true;
	}
	/** Take the numbers of the peer's connect or accept, without an answer. */
	meet(first: number): void {
		this.#told = this.peerFirst = this.expected = first;
	}
	/** Answer a connect of the peer. */
	accept(connect: Segment): void {
		this.meet(connect.seq);
		this.send(SEGMENT.ACCEPT, this.first, this.peerFirst);
	}
	/** Connect, wait for the accept, and acknowledge it unless told not to. */
	async open(acknowledge = true): Promise<void> {
		this.send(SEGMENT.CONNECT, this.first, 0);
		if (!(await this.until((s) => s.of(SEGMENT.ACCEPT).length > 0, 3000)))
			throw new Error(`node: port ${this.service} did not accept`);
		this.meet(this.of(SEGMENT.ACCEPT)[0]?.seq ?? 0);
		if (acknowledge) this.send(SEGMENT.ACK, this.first, this.expected);
	}
}
