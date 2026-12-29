/**
 * Decode the RoMON frames of a per-NIC capture to JSON lines.
 *
 *   bun decode-pcap.ts <file.pcap> --nic <MAC> [--type <n>] [--summary]
 *
 * `--nic` is the captured NIC's MAC: a frame from it is `tx`, any other `rx`.
 * With --summary, print one line per message type, direction and length.
 * The HMAC of an authenticated frame is derived from a secret, so it is
 * redacted and `frameHex` is left out. That is decided on the raw bytes, so a
 * frame that does not decode is covered too.
 */
import { basename } from "node:path";
import {
	decodeOverlay,
	field,
	isRomon,
	type OverlayDecode,
} from "./overlay.ts";
import { type PcapFrame, parsePcap } from "./pcap.ts";
import { REDACTED } from "./redact.ts";

export interface FrameRecord {
	seq: number;
	direction: "tx" | "rx";
	capture_point: string;
	ts: "redacted";
	/** Milliseconds since the first RoMON frame of the file. */
	tMs: number;
	frameHex?: string;
	decode: OverlayDecode;
}

const FLAG_AUTHENTICATED = 1;
const [HMAC_START, HMAC_END] = [26, 42];

export function toFrameRecord(
	f: PcapFrame,
	o: { nic: string; capturePoint: string; t0: number },
): FrameRecord {
	const decode = decodeOverlay(f.bytes);
	const authenticated =
		((f.bytes[15] ?? 0) & FLAG_AUTHENTICATED) !== 0 ||
		f.bytes.subarray(HMAC_START, HMAC_END).some((b) => b !== 0);
	const source = field(decode, "ethernet.source");
	return {
		seq: f.no,
		direction: source === o.nic.toLowerCase() ? "tx" : "rx",
		capture_point: o.capturePoint,
		ts: "redacted",
		tMs: Math.round((f.t - o.t0) * 1e4) / 10,
		...(authenticated
			? {}
			: { frameHex: Buffer.from(f.bytes).toString("hex") }),
		decode: authenticated
			? {
					...decode,
					fields: decode.fields.map((x) =>
						x.off < HMAC_END && x.off + x.len > HMAC_START
							? { ...x, value: REDACTED }
							: x,
					),
				}
			: decode,
	};
}

const SEGMENT_HEADER_END = "stream.acknowledgement";

/**
 * The frame of a stream segment with every payload byte after the first
 * `keep` written as 00. Throws unless the whole frame decoded as one segment,
 * so bytes the decoder did not place can never pass through.
 */
export function withoutPayload(r: FrameRecord, keep: number): Buffer {
	const refuse = (why: string): never => {
		throw new Error(`withoutPayload: frame ${r.seq} ${why}`);
	};
	if (!(keep >= 0)) return refuse("needs a `keep` of 0 or more");
	if (!r.frameHex) return refuse("is authenticated");
	if (!r.decode.ok) return refuse("did not decode");
	const bytes = Buffer.from(r.frameHex, "hex");
	if (field(r.decode, "header.length") !== bytes.length)
		return refuse("has another length than its header says");
	const { fields } = r.decode;
	const header = fields.findIndex((x) => x.name === SEGMENT_HEADER_END);
	const end = fields[header];
	if (!end) return refuse("is no stream segment");
	const after = fields.slice(header + 1);
	if (after.length > 1 || after.some((x) => x.name !== "data.payload"))
		return refuse("has bytes that are not payload after the segment header");
	const start = end.off + end.len;
	if (start + (after[0]?.len ?? 0) !== bytes.length)
		return refuse("is not covered by its fields");
	return bytes.fill(0, Math.min(start + keep, bytes.length));
}

export function readCaptureFile(
	bytes: Uint8Array,
	nic: string,
	capturePoint: string,
): { records: FrameRecord[]; otherFrames: number; truncatedTail: number } {
	const { frames, truncatedTail } = parsePcap(bytes);
	const romon = frames.filter((f) => isRomon(f.bytes));
	const t0 = romon[0]?.t ?? 0;
	return {
		records: romon.map((f) => toFrameRecord(f, { nic, capturePoint, t0 })),
		otherFrames: frames.length - romon.length,
		truncatedTail,
	};
}

if (import.meta.main) {
	const argv = process.argv.slice(2);
	const option = (name: string) => {
		const i = argv.indexOf(name);
		return i < 0 ? undefined : argv.splice(i, 2)[1];
	};
	const nic = option("--nic");
	const type = option("--type");
	const summary = argv.includes("--summary");
	const file = argv.find((a) => !a.startsWith("--"));
	if (!nic || !file) {
		console.error(
			"usage: decode-pcap.ts <file.pcap> --nic <MAC> [--type <n>] [--summary]",
		);
		process.exit(2);
	}
	const { records, otherFrames, truncatedTail } = readCaptureFile(
		new Uint8Array(await Bun.file(file).arrayBuffer()),
		nic,
		basename(file),
	);
	const wanted = records.filter(
		(r) =>
			type === undefined || field(r.decode, "header.type") === Number(type),
	);
	if (summary) {
		const count = new Map<string, number>();
		for (const r of wanted) {
			const key = `type=${field(r.decode, "header.type")} ${r.direction} length=${field(r.decode, "header.length")} ${r.decode.ok ? "ok" : `ERROR ${r.decode.error}`}`;
			count.set(key, (count.get(key) ?? 0) + 1);
		}
		for (const [k, n] of [...count].sort()) console.log(`${n}\t${k}`);
	} else for (const r of wanted) console.log(JSON.stringify(r));
	console.error(
		`romon=${records.length} other=${otherFrames} truncated-tail=${truncatedTail}`,
	);
}
