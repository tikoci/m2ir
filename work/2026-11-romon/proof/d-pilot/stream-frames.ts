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
 * message may follow. Lengths are unchanged. step-d-first-payloads.jsonl has
 * the first payload of one login and one plaintext stream whole, with the
 * names and the public key replaced. control-d-ids.json counts every type 3
 * frame of both captures by direction, ids and MACs.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CaptureManifest } from "../../harness/capture-manifest.ts";
import { type FrameRecord, readCaptureFile, withoutPayload } from "../../harness/decode-pcap.ts";
import { AGENT } from "../../harness/lab.ts";
import { CAPTURE_DIR, readSecrets } from "../../harness/lab-secrets.ts";
import { field } from "../../harness/overlay.ts";
import { findLeaks } from "../../harness/redact.ts";

const PAYLOAD_KEPT = 2;
const DATA = 3;
const [SEGMENT_DATA, SEGMENT_CLOSE] = [2, 4];
const WINBOX_PORT = 4;
const [TAG_PLAIN, TAG_LOGIN] = [1, 6];
const PUBLIC_KEY = 32;
const AGENT_USER = "lab-agent+r";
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

/** The first payload of a stream, with the login names and the key replaced. */
function firstPayload(rows: FrameRecord[]) {
	const r = rows.find((x) => f(x, "stream.type") === SEGMENT_DATA);
	const segment = r && withoutPayload(r, Number.POSITIVE_INFINITY);
	if (!segment) return undefined;
	const p = segment.subarray(segment.length - payloadLength(r));
	const tag = p[1];
	if (tag === TAG_LOGIN) {
		// [length][06][user][00][32-byte public key][parity]
		const zero = p.indexOf(0, 2);
		if (zero < 0 || p.length !== zero + 1 + PUBLIC_KEY + 1)
			throw new Error("stream-frames: not a login message");
		p.fill("u", 2, zero).fill(0, zero + 1, zero + 1 + PUBLIC_KEY);
		return { replaced: ["user", "public key"], payloadHex: p.toString("hex") };
	}
	if (tag === TAG_PLAIN) {
		for (let at = p.indexOf(AGENT_USER); at >= 0; at = p.indexOf(AGENT_USER))
			p.fill("a", at, at + AGENT_USER.length);
		const secrets = readSecrets();
		if (findLeaks(p, secrets).length > 0)
			throw new Error("stream-frames: a credential in a plaintext message");
		return { replaced: ["agent user"], payloadHex: p.toString("hex") };
	}
	return undefined; // the 05 framing is not understood, so none of it is kept
}
const payloadLength = (r: FrameRecord) =>
	r.decode.fields.find((x) => x.name === "data.payload")?.len ?? 0;

const lines: string[] = [];
const payloads: string[] = [];
const idCounts: Record<string, Record<string, number>> = {};
agent.captures.forEach(({ file }, i) => {
	const seen = new Set<string>();
	const streams = streamsOf(file);
	const counts: Record<string, number> = {};
	for (const r of streams.flat()) {
		const key = `${r.direction} ethernet ${f(r, "ethernet.source")} > ${f(r, "ethernet.destination")}, ids ${f(r, "data.source-id")} > ${f(r, "data.destination-id")}`;
		counts[key] = (counts[key] ?? 0) + 1;
	}
	idCounts[`capture ${i + 1}`] = counts;
	for (const rows of streams) {
		const kind = kindOf(rows);
		if (seen.has(kind)) continue;
		seen.add(kind);
		const first = i === 0 ? firstPayload(rows) : undefined;
		if (first && !payloads.some((p) => p.includes(`"stream":"${kind.slice(0, 2)}`)))
			payloads.push(`${JSON.stringify({ stream: kind, ...first })}\n`);
		const t0 = rows[0]?.tMs ?? 0;
		for (const r of rows) {
			const tMs = Math.round((r.tMs - t0) * 10) / 10;
			const close = f(r, "stream.type") === SEGMENT_CLOSE;
			if (kind !== "05 closed" && tMs > PREFIX_MS && !close) continue;
			lines.push(
				`${JSON.stringify({ capture: i + 1, stream: kind, seq: r.seq, direction: r.direction, tMs, frameHex: withoutPayload(r, PAYLOAD_KEPT).toString("hex") })}\n`,
			);
		}
	}
	console.log(file, [...seen]);
});
const write = (name: string, text: string) =>
	writeFileSync(join(import.meta.dir, name), text);
write("step-d-stream-frames.jsonl", lines.join(""));
write("step-d-first-payloads.jsonl", payloads.join(""));
write("control-d-ids.json", `${JSON.stringify(idCounts, null, "\t")}\n`);
console.log(lines.length, "frames");
