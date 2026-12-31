/**
 * Connects that got a link id without the logged-in key although the login was
 * good: what the streams of these links show, from the raw captures of W4.
 *
 *   bun work/2026-11-romon/proof/w4-lifetime/late-login.ts
 *
 * Offline. Needs the captures and transcripts outside the repo; writes
 * control-late-login.json. Of a payload it keeps the length and the second byte,
 * the framing tag of the WinBox stream (transport.yaml).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";
import { clockOffset, JITTER_MS, linksIn, messagesOf, requestsTo, state } from "./client-side.ts";

const here = (name: string) =>
	JSON.parse(readFileSync(join(import.meta.dir, name), "utf8"));
type Manifest = { "romon-agent": { captures: { file: string }[] } };
const LABS: Array<[lab: number, manifest: Manifest, transcripts: string[]]> = [
	[1, here("control-captures.json"), ["w4/step-w4-full.jsonl"]],
	[
		3,
		here("control-rerun-2.json").captures,
		["w4-rerun-2/step-w4-limit.jsonl", "w4-rerun-2/step-w4-full.jsonl"],
	],
	[
		4,
		here("control-rerun-3.json").captures,
		["w4-rerun-3/step-w4-full.jsonl", "w4-rerun-3/step-w4-late.jsonl"],
	],
	[
		5,
		here("control-rerun-4.json").captures,
		["w4-rerun-4/step-w4-full.jsonl", "w4-rerun-4/step-w4-late.jsonl"],
	],
];
const NAMES = ["connect", "accept", "data", "ack", "close", "reset"];
const WINBOX = 4;
const cases: object[] = [];
for (const [lab, manifest, transcripts] of LABS) {
	const file = manifest["romon-agent"].captures[0]?.file ?? "";
	const segments = parsePcap(readFileSync(join(state, "captures", file)))
		.frames.filter((f) => isRomon(f.bytes))
		.map((f) => {
			const r = toFrameRecord(f, { nic: "", capturePoint: "", t0: 0 });
			const get = (name: string) => field(r.decode, name);
			const payload = String(get("data.payload") ?? "");
			const fromAgent = Number(get("data.destination-port")) === WINBOX;
			return {
				t: f.t * 1000,
				type: get("stream.type"),
				fromAgent,
				port: Number(get(fromAgent ? "data.source-port" : "data.destination-port")),
				bytes: payload.length / 2,
				framing: payload.slice(2, 4),
			};
		})
		.filter((s) => s.type !== undefined);
	const captureEnd = Math.max(...segments.map((s) => s.t));
	const handshakes = segments.filter((s) => s.fromAgent && s.type === 0);
	for (const transcript of transcripts) {
		const messages = messagesOf(transcript);
		const links = linksIn(messages);
		for (const l of links.filter((x) => !x.loggedIn)) {
			// The clocks drift by more than JITTER_MS in some minutes, so they are
			// matched on the links around this one.
			const offset = clockOffset(
				handshakes.map((s) => s.t),
				links.filter((x) => Math.abs(x.asked - l.asked) < 30_000),
			);
			const t0 = l.asked + offset;
			const ports = new Set(
				handshakes
					.filter((s) => s.t > t0 - JITTER_MS && s.t < l.answered + offset - JITTER_MS)
					.map((s) => s.port),
			);
			if (ports.size !== 1) throw new Error(`late-login: ${ports.size} streams`);
			const own = segments.filter(
				(s) => ports.has(s.port) && s.t > t0 - JITTER_MS && s.t < l.answered + offset + 5000,
			);
			cases.push({
				lab,
				transcript,
				link: `0x${l.id.toString(16)}`,
				"links opened in the 30 s before": links.filter(
					(x) => x.loggedIn && x.asked < l.asked && x.asked > l.asked - 30_000,
				).length,
				"answered after ms": l.answered - l.asked,
				// The excerpt runs to 5 s after the reply, or to the capture's end.
				"excerpt ends at ms": Math.round(
					Math.min(l.answered + offset + 5000, captureEnd) - t0,
				),
				reply: l.reply.entries,
				"requests to it": requestsTo(messages, l),
				"stream, ms from the request": own
					.filter((s) => s.type !== 3)
					.map((s) =>
						[
							Math.round(s.t - t0),
							s.fromAgent ? "agent" : "target",
							NAMES[Number(s.type)] ?? s.type,
							...(s.bytes ? [`${s.bytes}B`, s.framing] : []),
						].join(" "),
					),
			});
		}
		cases.push({ lab, transcript, connects: links.length });
	}
}
const lines = cases.map((c) => `\t\t${JSON.stringify(c)}`).join(",\n");
writeFileSync(
	join(import.meta.dir, "control-late-login.json"),
	`{\n\t"cases": [\n${lines}\n\t]\n}\n`,
);
console.log(lines);
