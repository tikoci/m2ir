/**
 * How long the target had been silent on each link the agent ended, from a raw
 * capture of W4, to check the period of the agent's sweep.
 *
 *   bun silence.ts <capture.pcap>
 *
 * Offline; the capture is outside the repo. Writes control-w4-silence.json.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";

const WINBOX_PORT = 4;
const [CONNECT, DATA, CLOSE] = [0, 2, 4];
/** Ends by a full agent come after 1.5 s of silence; a sweep after 120. */
const SWEPT_S = 100;
interface Stream {
	first: unknown;
	seen: Set<unknown>;
	lastData: number | null;
	longest: number;
	swept: { t: number; silent: number } | null;
	closed: boolean;
}
const path = process.argv[2];
if (!path) throw new Error("usage: silence.ts <capture.pcap>");
const streams: Stream[] = [];
const byPort = new Map<number, Stream>();
for (const f of parsePcap(readFileSync(path)).frames) {
	if (!isRomon(f.bytes)) continue;
	const r = toFrameRecord(f, { nic: "", capturePoint: "", t0: 0 });
	const get = (name: string) => field(r.decode, name);
	if (get("stream.type") === undefined) continue;
	const type = Number(get("stream.type"));
	const src = Number(get("data.source-port"));
	const dst = Number(get("data.destination-port"));
	if (src !== WINBOX_PORT && dst !== WINBOX_PORT) continue;
	const byAgent = dst === WINBOX_PORT;
	const port = byAgent ? src : dst;
	const sequence = get("stream.sequence");
	let s = byPort.get(port);
	if (byAgent && type === CONNECT && s?.first !== sequence) {
		s = {
			first: sequence,
			seen: new Set(),
			lastData: null,
			longest: 0,
			swept: null,
			closed: false,
		};
		byPort.set(port, s);
		streams.push(s);
	}
	if (!s || s.closed) continue;
	const silent = s.lastData === null ? 0 : f.t - s.lastData;
	if (!byAgent && type === DATA && !s.seen.has(sequence)) {
		s.seen.add(sequence);
		s.longest = Math.max(s.longest, silent);
		s.lastData = f.t;
	}
	if (type === CLOSE) {
		s.closed = true;
		s.longest = Math.max(s.longest, silent);
		if (byAgent && silent > SWEPT_S) s.swept = { t: f.t, silent };
	}
}
const round = (x: number) => Math.round(x * 1000) / 1000;
const swept = streams.flatMap((s) => (s.swept ? [s.swept] : []));
const first = Math.min(...swept.map((s) => s.t));
const sweeps = [...Map.groupBy(swept, (s) => Math.round(s.t - first)).values()].map(
	(of) => ({
		"s after the first": round(Math.min(...of.map((s) => s.t)) - first),
		links: of.length,
		"silent s": [
			round(Math.min(...of.map((s) => s.silent))),
			round(Math.max(...of.map((s) => s.silent))),
		],
	}),
);
const out = {
	capture: basename(path),
	links: streams.length,
	"longest silence of the target on any link s": round(
		Math.max(...streams.map((s) => s.longest)),
	),
	sweeps,
};
writeFileSync(
	join(import.meta.dir, "control-w4-silence.json"),
	`${JSON.stringify(out, null, "\t")}\n`,
);
console.log(JSON.stringify(out));
