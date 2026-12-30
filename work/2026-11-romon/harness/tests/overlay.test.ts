// cspell:ignore seqerr
// Frames laid out by hand from the format in candidates.yaml, with locally
// administered MACs. Offsets and lengths are literals, not computed
// by the codec.
import { describe, expect, test } from "bun:test";
import {
	type FrameRecord,
	readCaptureFile,
	withoutPayload,
} from "../decode-pcap.ts";
import { decodeOverlay, field, isRomon } from "../overlay.ts";
import { framesFrom, parsePcap, pcapEnd } from "../pcap.ts";

const bytes = (s: string) =>
	new Uint8Array(
		Buffer.from(s.replace(/\/\/.*$/gm, "").replace(/\s/g, ""), "hex"),
	);

const AGENT = "02 aa 00 00 00 01";
const TARGET = "02 bb 00 00 00 02";
const ZERO24 = "00 ".repeat(24);

/** 98 B: a probe from the first hop. */
const DISCOVER = `
	01 80 c2 00 88 bf ${AGENT} 88 bf
	01 00 00 62 ${ZERO24}
	${AGENT} ff ff ff ff ff ff
	00 00 00 00 00 00 00 00
	01 22 ${AGENT}
		00 00 00 00 00 00 00 00 00 00 00 00 00 00
		00 00 00 0a 06 3e 00 64 ${AGENT}`;

/** 104 B: stream type 0 to port 4, one hop, no payload. */
const CONNECT = `
	${TARGET} ${AGENT} 88 bf
	03 00 00 54 ${ZERO24}
	${AGENT} ${TARGET}
	01 00 00 00 00 00
		00 00 00 06 ${TARGET}
	48 f7 00 04
	00 c0 05 b0 07 d8 00 00 00 00`;

function coversEveryByte(frame: Uint8Array): void {
	let at = 0;
	for (const f of decodeOverlay(frame).fields) {
		expect(f.off).toBe(at);
		at += f.len;
	}
	expect(at).toBe(frame.length);
}

describe("overlay codec", () => {
	test("discover: header, empty route, route TLV", () => {
		const frame = bytes(DISCOVER);
		expect(frame.length).toBe(0x62);
		const d = decodeOverlay(frame);
		expect(d.ok).toBe(true);
		expect(d.fields.find((f) => f.name === "discover.requester-id")).toEqual({
			off: 42,
			len: 6,
			name: "discover.requester-id",
			value: "02:aa:00:00:00:01",
		});
		expect(field(d, "header.length")).toBe(98);
		expect(field(d, "tlv[0].tag")).toBe(1);
		expect(d.fields.find((f) => f.name === "tlv[0].route.b.cost")).toEqual({
			off: 90,
			len: 2,
			name: "tlv[0].route.b.cost",
			value: 100,
		});
		expect(field(d, "tlv[0].route.b.l2mtu?")).toBe(1598);
		coversEveryByte(frame);
	});

	test("response TLVs: identity, version, board, uptime; tag 2 stays raw", () => {
		const frame = bytes(`
			${AGENT} ${TARGET} 88 bf
			02 00 00 60 ${ZERO24}
			${AGENT} ${TARGET}
			00 00 00 00 00 00 00 00
			02 04 00 01 51 80
			03 02 41 42
			04 04 07 19 66 03
			05 03 43 48 52
			05 05 41 42 43 44 45
			06 04 00 00 0e 10`);
		expect(frame.length).toBe(0x60);
		const d = decodeOverlay(frame);
		expect(d.ok).toBe(true);
		expect(field(d, "tlv[0].unknown")).toBe("00015180");
		expect(field(d, "tlv[1].identity")).toBe("AB");
		expect(field(d, "tlv[2].version")).toBe("07196603");
		expect(field(d, "tlv[3].board")).toBe("CHR");
		expect(field(d, "tlv[5].uptime?")).toBe(3600);
		coversEveryByte(frame);
	});

	test("data: route, ports, stream header", () => {
		const frame = bytes(CONNECT);
		expect(frame.length).toBe(0x54);
		const d = decodeOverlay(frame);
		expect(d.ok).toBe(true);
		expect(field(d, "route.hop[0].mac")).toBe("02:bb:00:00:00:02");
		expect(field(d, "data.source-port")).toBe(0x48f7);
		expect(field(d, "data.destination-port")).toBe(4);
		expect(field(d, "stream.type")).toBe(0);
		expect(field(d, "stream.sequence")).toBe(0x05b007d8);
		coversEveryByte(frame);
	});

	test("ping has no stream header; padding after header.length is separate", () => {
		const frame = bytes(`
			${TARGET} ${AGENT} 88 bf
			03 00 00 4c ${ZERO24}
			${AGENT} ${TARGET}
			01 00 00 00 00 00
				00 00 00 06 ${TARGET}
			18 84 00 01 00 00
			ee ee`);
		const d = decodeOverlay(frame);
		expect(field(d, "data.payload")).toBe("0000");
		expect(field(d, "stream.type")).toBeUndefined();
		expect(field(d, "ethernet.padding")).toBe("eeee");
		coversEveryByte(frame);
	});

	test("an even hop count is padded to a multiple of 4", () => {
		const frame = bytes(`
			${TARGET} ${AGENT} 88 bf
			03 00 00 56 ${ZERO24}
			${AGENT} 02 cc 00 00 00 03
			02 00 00 00 00 00
				00 00 00 06 ${TARGET}
				00 00 00 07 02 cc 00 00 00 03
			00 00
			18 84 00 01`);
		expect(frame.length).toBe(0x56);
		const d = decodeOverlay(frame);
		expect(d.ok).toBe(true);
		expect(field(d, "route.hop[1].interface-id")).toBe(7);
		expect(field(d, "data.source-port")).toBe(0x1884);
		expect(field(d, "data.destination-port")).toBe(1);
		coversEveryByte(frame);
	});

	test("fragments: only a lone last fragment at 0 has ports", () => {
		const fragment = (word: string) =>
			bytes(CONNECT.replace("01 00 00 00 00 00\n", `01 00 12 34 ${word}\n`));
		const middle = decodeOverlay(fragment("00 09"));
		expect(field(middle, "fragment.id")).toBe(0x1234);
		expect(field(middle, "fragment.payload")).toHaveLength(28);
		expect(field(middle, "data.source-port")).toBeUndefined();
		const last = decodeOverlay(fragment("05 b3"));
		expect(field(last, "data.source-port")).toBeUndefined();
		const lone = decodeOverlay(fragment("00 03"));
		expect(field(lone, "data.source-port")).toBe(0x48f7);
	});

	test("sequence error and hello carry no RoMON ids", () => {
		const auth = `00 00 00 00 00 00 01 02 ${"5a ".repeat(16)}`;
		const seqErr = decodeOverlay(
			bytes(`${TARGET} ${AGENT} 88 bf 04 01 00 32 ${auth}
				00 00 00 00 00 00 01 05`),
		);
		expect(seqErr.ok).toBe(true);
		expect(field(seqErr, "header.flags")).toBe(1);
		expect(field(seqErr, "header.sequence")).toBe("0000000000000102");
		expect(field(seqErr, "seqerr.last-sequence")).toBe("0000000000000105");
		const hello = decodeOverlay(
			bytes(`01 80 c2 00 88 bf ${AGENT} 88 bf 05 01 00 3a ${auth}
				${"11 ".repeat(16)}`),
		);
		expect(hello.ok).toBe(true);
		expect(field(hello, "hello.unknown")).toBe("11".repeat(16));
	});

	const broken: Array<[string, string, RegExp]> = [
		[
			"length past the frame",
			CONNECT.replace("00 54", "00 55"),
			/header.length 85/,
		],
		[
			"length inside the header",
			CONNECT.replace("00 54", "00 0c"),
			/header.length 12/,
		],
		["unknown type", CONNECT.replace("03 00 00 54", "09 00 00 54"), /type 9/],
		[
			"route count too large",
			CONNECT.replace("01 00 00 00 00 00\n", "0f 00 00 00 00 00\n"),
			/route.hop/,
		],
		[
			"TLV longer than the frame",
			DISCOVER.replace("01 22", "01 23"),
			/tlv\[0\] tag 1 length 35/,
		],
	];
	for (const [what, hex, why] of broken)
		test(`stops and keeps the bytes: ${what}`, () => {
			const frame = bytes(hex);
			const d = decodeOverlay(frame);
			expect(d.ok).toBe(false);
			if (!d.ok) expect(d.error).toMatch(why);
			coversEveryByte(frame);
		});

	test("every truncation of a frame is reported, never thrown", () => {
		const frame = bytes(CONNECT);
		for (let n = 0; n < frame.length; n++) {
			expect(decodeOverlay(frame.subarray(0, n)).ok).toBe(false);
			coversEveryByte(frame.subarray(0, n));
		}
	});

	test("another EtherType is not RoMON", () => {
		const arp = bytes(CONNECT.replace("88 bf", "08 06"));
		expect(isRomon(arp)).toBe(false);
		expect(() => decodeOverlay(arp)).toThrow("not RoMON");
	});
});

describe("pcap", () => {
	const record = (sec: number, frame: Uint8Array) => {
		const n = Buffer.alloc(4);
		n.writeUInt32LE(frame.length);
		const t = Buffer.alloc(8);
		t.writeUInt32LE(sec);
		t.writeUInt32LE(500_000, 4);
		return Buffer.concat([t, n, n, frame]);
	};
	const header = bytes(
		"d4 c3 b2 a1 02 00 04 00 00 00 00 00 00 00 00 00 00 00 04 00 01 00 00 00",
	);
	const arp = bytes(CONNECT.replace("88 bf", "08 06"));
	const file = new Uint8Array(
		Buffer.concat([
			header,
			record(100, bytes(DISCOVER)),
			record(101, arp),
			record(102, bytes(CONNECT)),
		]),
	);

	test("frames, times, and a tail cut while the VM still writes", () => {
		const p = parsePcap(file);
		expect(p.frames.map((f) => [f.no, f.t, f.bytes.length])).toEqual([
			[1, 100.5, 98],
			[2, 101.5, 84],
			[3, 102.5, 84],
		]);
		expect(p.truncatedTail).toBe(0);
		const cut = parsePcap(file.subarray(0, file.length - 1));
		expect(cut.frames.length).toBe(2);
		expect(cut.truncatedTail).toBe(16 + 84 - 1);
	});

	test("a checkpoint taken inside a half-written record is still a boundary", () => {
		const two = file.length - 16 - 84;
		for (const size of [two, two + 5, two + 16, file.length - 1]) {
			expect(pcapEnd(file.subarray(0, size))).toBe(two);
			expect(framesFrom(file, two).map((f) => f.t)).toEqual([102.5]);
		}
		expect(framesFrom(file, pcapEnd(file))).toEqual([]);
	});

	test("big-endian files, wrong magic, wrong link type", () => {
		const be = bytes(
			"a1 b2 c3 d4 00 02 00 04 00 00 00 00 00 00 00 00 00 04 00 00 00 00 00 01",
		);
		expect(parsePcap(be).frames).toEqual([]);
		expect(() => parsePcap(new Uint8Array(24))).toThrow("bad magic");
		const wifi = new Uint8Array(header);
		wifi[20] = 105;
		expect(() => parsePcap(wifi)).toThrow("link type 105");
	});

	test("records: direction from the NIC, other traffic counted, numbering kept", () => {
		const r = readCaptureFile(file, "02:AA:00:00:00:01", "agent-ether2");
		expect(r.otherFrames).toBe(1);
		expect(r.records.map((x) => [x.seq, x.direction, x.tMs])).toEqual([
			[1, "tx", 0],
			[3, "tx", 2000],
		]);
		const peer = readCaptureFile(file, "02:bb:00:00:00:02", "target-ether2");
		expect(peer.records[0]?.direction).toBe("rx");
	});

	test("an authenticated frame is written without its bytes or HMAC", () => {
		const signed = bytes(CONNECT.replace(ZERO24, "5a ".repeat(24)));
		const r = readCaptureFile(
			new Uint8Array(Buffer.concat([header, record(1, signed)])),
			"02:aa:00:00:00:01",
			"x",
		);
		expect(JSON.stringify(r)).not.toContain("5a".repeat(16));
		expect(r.records[0]?.frameHex).toBeUndefined();
	});

	test("nor does one with a wrong length or an unknown type leak it", () => {
		for (const start of ["03 01 0f ff", "09 01 00 54", "03 00 0f ff"]) {
			const bad = bytes(
				CONNECT.replace("03 00 00 54", start).replace(ZERO24, "5a ".repeat(24)),
			);
			const r = readCaptureFile(
				new Uint8Array(Buffer.concat([header, record(1, bad)])),
				"02:aa:00:00:00:01",
				"x",
			);
			expect(r.records[0]?.decode.ok).toBe(false);
			expect(r.records[0]?.frameHex).toBeUndefined();
			expect(JSON.stringify(r)).not.toContain("5a".repeat(16));
		}
	});
});

describe("withoutPayload", () => {
	const record = (frame: Uint8Array): FrameRecord => ({
		seq: 1,
		direction: "tx",
		capture_point: "test",
		ts: "redacted",
		tMs: 0,
		frameHex: Buffer.from(frame).toString("hex"),
		decode: decodeOverlay(frame),
	});
	/** CONNECT turned into a segment that carries "SECRET". */
	const DATA = CONNECT.replace("03 00 00 54", "03 00 00 5a")
		.replace("00 c0 05 b0", "02 c0 05 b0")
		.concat(" 53 45 43 52 45 54");

	test("keeps the headers and the first bytes, zeroes the rest", () => {
		const frame = bytes(DATA);
		const out = withoutPayload(record(frame), 2);
		expect(out.length).toBe(frame.length);
		expect(out.subarray(0, 86).equals(frame.subarray(0, 86))).toBe(true);
		expect(out.subarray(86).toString("hex")).toBe("00000000");
		const empty = bytes(CONNECT);
		expect(withoutPayload(record(empty), 2).equals(empty)).toBe(true);
		for (const keep of [-1, Number.NaN])
			expect(() => withoutPayload(record(frame), keep)).toThrow("`keep`");
	});

	test("refuses every frame it cannot place whole", () => {
		const secret = "SECRET";
		const refused: Record<string, string> = {
			"no stream segment": DATA.replace("48 f7 00 04", "48 f7 00 09"),
			"a fragment": DATA.replace("01 00 00 00 00 00", "01 00 00 07 00 01"),
			"a wrong length": DATA.replace("03 00 00 5a", "03 00 00 56"),
			"an unknown type": DATA.replace("03 00 00 5a", "09 00 00 5a"),
			"a discovery frame": DISCOVER,
		};
		for (const [name, frame] of Object.entries(refused)) {
			const r = record(bytes(frame));
			expect(() => withoutPayload(r, 2), name).toThrow(/^withoutPayload: /);
			try {
				withoutPayload(r, 2);
			} catch (e) {
				expect((e as Error).message).not.toContain(secret);
			}
		}
	});
});
