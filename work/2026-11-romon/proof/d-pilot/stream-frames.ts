// cspell:ignore pcaps
/**
 * D-pilot: whole type 3 frames, so that offsets can be checked without the
 * harness decoder (a gap the blind review named). Offline, reads the agent's
 * two pcaps in LAB_DIR, as listed in ../l0-lab/control-captures.json.
 *
 *   bun stream-frames.ts
 *
 * Kept: each frame's headers and the first two payload bytes. Every later
 * payload byte is written as 00, because a login exchange or a plaintext
 * message may follow. Lengths are unchanged.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CaptureManifest } from "../../harness/capture-manifest.ts";
import { type FrameRecord, readCaptureFile } from "../../harness/decode-pcap.ts";
import { AGENT } from "../../harness/lab.ts";
import { CAPTURE_DIR } from "../../harness/lab-secrets.ts";
import { field } from "../../harness/overlay.ts";

const PAYLOAD_KEPT = 2;
const DATA = 3;
const [SEGMENT_DATA, SEGMENT_CLOSE] = [2, 4];
const WINBOX_PORT = 4;
/** Past the first keepalive, 10 s after the open. */
const PREFIX_MS = 10_500;

const manifest = (await Bun.file(
	join(import.meta.dir, "..", "l0-lab", "control-captures.json"),
).json()) as CaptureManifest;
const agent = manifest[AGENT];
if (!agent) throw new Error("stream-frames: no capture for the agent");

const f = (r: FrameRecord, name: string) => field(r.decode, name);

function streamsOf(file: string): FrameRecord[][] {
	const { records } = readCaptureFile(
		readFileSync(join(CAPTURE_DIR, file)),
		agent?.ether2 ?? "",
		`${AGENT}/ether2`,
	);
	const streams = new Map<number, FrameRecord[]>();
	for (const r of records) {
		if (f(r, "header.type") !== DATA) continue;
		const src = Number(f(r, "data.source-port"));
		const port = src === WINBOX_PORT ? Number(f(r, "data.destination-port")) : src;
		streams.set(port, [...(streams.get(port) ?? []), r]);
	}
	return [...streams.values()];
}

/** The framing tag of the first DATA segment, and whether a close was seen. */
function kindOf(rows: FrameRecord[]): string {
	const first = rows.find((r) => f(r, "stream.type") === SEGMENT_DATA);
	const tag = String(first && f(first, "data.payload")).slice(2, 4);
	return `${tag} ${rows.some((r) => f(r, "stream.type") === SEGMENT_CLOSE) ? "closed" : "open"}`;
}

function frameHex(r: FrameRecord): string {
	if (!r.frameHex) throw new Error(`stream-frames: frame ${r.seq} is authenticated`);
	const bytes = Buffer.from(r.frameHex, "hex");
	const payload = r.decode.fields.find((x) => x.name === "data.payload");
	if (payload) bytes.fill(0, payload.off + PAYLOAD_KEPT);
	return bytes.toString("hex");
}

const lines: string[] = [];
agent.captures.forEach(({ file }, i) => {
	const seen = new Set<string>();
	for (const rows of streamsOf(file)) {
		const kind = kindOf(rows);
		if (seen.has(kind)) continue;
		seen.add(kind);
		const t0 = rows[0]?.tMs ?? 0;
		for (const r of rows) {
			const tMs = Math.round((r.tMs - t0) * 10) / 10;
			const close = f(r, "stream.type") === SEGMENT_CLOSE;
			if (kind !== "05 closed" && tMs > PREFIX_MS && !close) continue;
			lines.push(
				`${JSON.stringify({ capture: i + 1, stream: kind, seq: r.seq, direction: r.direction, tMs, frameHex: frameHex(r) })}\n`,
			);
		}
	}
	console.log(file, [...seen]);
});
writeFileSync(join(import.meta.dir, "step-d-stream-frames.jsonl"), lines.join(""));
console.log(lines.length, "frames");
