// cspell:ignore grawity's ETHERTYPE seqerr
/**
 * RoMON overlay codec, decode only. HYPOTHESIS, not schema (the checked part
 * is in physical/romon.yaml and profiles/romon/): the layout comes
 * from grawity's sample frames (source-inventory S4) and from reading the
 * 7.25.3 romon binary (candidates.yaml), and is what R1 and R2 test. Names
 * marked `?` are guesses.
 *
 * The result is a flat list of fields that covers every byte of the frame
 * exactly once, so a reader can ask what any offset is. Bytes the layout does
 * not explain are fields named `*.unknown` or `unparsed`; an unknown message
 * type or an impossible length stops the parse and keeps the rest.
 */
export const ETHERTYPE_ROMON = 0x88bf;

export interface Field {
	/** Offset from the start of the Ethernet frame. */
	off: number;
	len: number;
	name: string;
	/** Numbers for integers, text for strings, hex or a MAC otherwise. */
	value: number | string;
}

export type OverlayDecode =
	| { ok: true; fields: Field[] }
	| { ok: false; error: string; fields: Field[] };

export const MESSAGE_TYPES: Record<number, string> = {
	1: "Discover",
	2: "DiscoverResp",
	3: "Data",
	4: "SeqErr",
	5: "Hello",
};
export const TLV_TAGS: Record<number, string> = {
	1: "route",
	3: "identity",
	4: "version",
	5: "board",
	6: "uptime?",
};
/** Overlay ports whose payload starts with the stream header. */
const STREAM_PORTS = new Set([3, 4]);
const ROUTE_TLV_LENGTH = 34;

class Stop extends Error {}

class FrameReader {
	off = 0;
	readonly fields: Field[] = [];
	private readonly view: DataView;
	constructor(
		readonly buf: Uint8Array,
		public end: number,
	) {
		this.view = new DataView(buf.buffer, buf.byteOffset, buf.length);
	}
	get left(): number {
		return this.end - this.off;
	}
	private take(
		len: number,
		name: string,
		read: (o: number) => number | string,
	) {
		if (len > this.left)
			throw new Stop(`${name} needs ${len} B, ${this.left} left`);
		const value = read(this.off);
		this.fields.push({ off: this.off, len, name, value });
		this.off += len;
		return value;
	}
	u8(name: string): number {
		return this.take(1, name, (o) => this.view.getUint8(o)) as number;
	}
	u16(name: string): number {
		return this.take(2, name, (o) => this.view.getUint16(o)) as number;
	}
	u32(name: string): number {
		return this.take(4, name, (o) => this.view.getUint32(o)) as number;
	}
	hex(len: number, name: string): string {
		return this.take(len, name, (o) =>
			Buffer.from(this.buf.subarray(o, o + len)).toString("hex"),
		) as string;
	}
	mac(name: string): string {
		return this.take(6, name, (o) =>
			[...this.buf.subarray(o, o + 6)]
				.map((b) => b.toString(16).padStart(2, "0"))
				.join(":"),
		) as string;
	}
	text(len: number, name: string): string {
		return this.take(len, name, (o) =>
			new TextDecoder().decode(this.buf.subarray(o, o + len)),
		) as string;
	}
	/** A u64 as 16 hex digits: JSON numbers cannot hold one. */
	u64(name: string): string {
		return this.hex(8, name);
	}
	rest(name: string): void {
		if (this.left > 0) this.hex(this.left, name);
	}
}

function readHops(r: FrameReader, count: number): void {
	for (let i = 0; i < count; i++) {
		// A hop ahead: the id of the sending router's own interface, and the MAC
		// of the next router. A used one: the receiving router's own incoming
		// interface, and the MAC the frame came from.
		r.u32(`route.hop[${i}].interface-id`);
		r.mac(`route.hop[${i}].mac`);
	}
}

function readTlvs(r: FrameReader): void {
	for (let i = 0; r.left > 0; i++) {
		const tag = r.u8(`tlv[${i}].tag`);
		const len = r.u8(`tlv[${i}].length`);
		const name = `tlv[${i}].${TLV_TAGS[tag] ?? "unknown"}`;
		if (len > r.left)
			throw new Stop(
				`tlv[${i}] tag ${tag} length ${len} exceeds ${r.left} left`,
			);
		if (tag === 1 && len === ROUTE_TLV_LENGTH) {
			r.mac(`${name}.node`);
			for (const side of ["a", "b"]) {
				r.u32(`${name}.${side}.link-id?`);
				r.u16(`${name}.${side}.l2mtu?`);
				r.u16(`${name}.${side}.cost`);
				r.mac(`${name}.${side}.mac`);
			}
		} else if (tag === 3 || tag === 5) r.text(len, name);
		else if (tag === 6 && len === 4) r.u32(name);
		else r.hex(len, name);
	}
}

const FRAGMENT = 1;
const LAST_FRAGMENT = 2;

function readData(r: FrameReader): void {
	const count = r.u8("route.count");
	r.u8("route.pointer");
	r.u16("fragment.id");
	// Bit 0 says this is a fragment, bit 1 that it is the last; the rest is
	// the byte offset, a multiple of 8.
	const word = r.u16("fragment.offset-and-flags");
	readHops(r, count);
	// The payload starts on a multiple of 4 from the route header.
	if (count % 2 === 0) r.hex(2, "route.padding");
	const whole = (word & FRAGMENT) === 0 || (word & ~FRAGMENT) === LAST_FRAGMENT;
	if (!whole) {
		r.rest("fragment.payload");
		return;
	}
	const src = r.u16("data.source-port");
	const dst = r.u16("data.destination-port");
	if (STREAM_PORTS.has(src) || STREAM_PORTS.has(dst)) {
		r.u8("stream.type");
		r.u8("stream.unknown");
		r.u32("stream.sequence");
		r.u32("stream.acknowledgement");
	}
	r.rest("data.payload");
}

/** Decode one Ethernet frame. Throws only when it is not RoMON at all. */
export function decodeOverlay(frame: Uint8Array): OverlayDecode {
	const r = new FrameReader(frame, frame.length);
	try {
		r.mac("ethernet.destination");
		r.mac("ethernet.source");
		const etherType = r.u16("ethernet.type");
		if (etherType !== ETHERTYPE_ROMON)
			throw new Error(`not RoMON: EtherType 0x${etherType.toString(16)}`);
		const type = r.u8("header.type");
		r.u8("header.flags");
		const length = r.u16("header.length");
		// The length counts from the start of the Ethernet header.
		if (length > frame.length || length < r.off)
			throw new Stop(`header.length ${length}, frame has ${frame.length} B`);
		r.end = length;
		r.u64("header.sequence");
		r.hex(16, "header.hmac");
		if (type === 1 || type === 2) {
			// A reply keeps the request's order: the requester stays first.
			r.mac("discover.requester-id");
			r.mac("discover.responder-id");
			const count = r.u8("route.count");
			r.u8("route.pointer");
			r.u8("route.mode?"); // 0 in a flood, 1 with a hop list
			r.hex(5, "route.unknown");
			readHops(r, count);
			readTlvs(r);
		} else if (type === 3) {
			r.mac("data.source-id");
			r.mac("data.destination-id");
			readData(r);
		} else if (type === 4) {
			r.u64("seqerr.last-sequence");
			r.rest("body.unknown");
		} else if (type === 5) r.rest("hello.unknown");
		else throw new Stop(`unknown message type ${type}`);
		r.end = frame.length;
		r.rest("ethernet.padding");
		return { ok: true, fields: r.fields };
	} catch (e) {
		if (!(e instanceof Stop)) throw e;
		r.end = frame.length;
		r.rest("unparsed");
		return { ok: false, error: e.message, fields: r.fields };
	}
}

export function isRomon(frame: Uint8Array): boolean {
	return (
		frame.length >= 14 &&
		(((frame[12] ?? 0) << 8) | (frame[13] ?? 0)) === ETHERTYPE_ROMON
	);
}

/** The value of a named field, or undefined. */
export function field(
	d: OverlayDecode,
	name: string,
): number | string | undefined {
	return d.fields.find((f) => f.name === name)?.value;
}
