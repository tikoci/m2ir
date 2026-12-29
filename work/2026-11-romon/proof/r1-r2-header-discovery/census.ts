// cspell:ignore pcaps
/**
 * R1: every RoMON frame of both captures, by type, and both ends compared.
 * Offline, reads the pcaps in LAB_DIR.
 *
 *   bun census.ts
 *
 * Stream payloads are cut to their first two bytes: the framing shows, the
 * login exchange does not.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type FrameRecord,
	readCaptureFile,
} from "../../harness/decode-pcap.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import { liveMachines } from "../../harness/lab-machines.ts";
import { field } from "../../harness/overlay.ts";

const STREAMS_KEPT = 4; // enough for a login, a dead no-user link and a refusal
const FRAMES_PER_STREAM = 13;

const read = (name: string): FrameRecord[] => {
	const m = liveMachines().find((x) => x.name === name);
	const nic = m?.networks[1]?.mac;
	const path = m?.captures?.["ether2"];
	if (!nic || !path) throw new Error(`census: no capture for ${name}`);
	return readCaptureFile(readFileSync(path), nic, `${name}/ether2`).records;
};
const [agent, target] = [read(AGENT), read(TARGET)];

const count = (rows: string[]) => {
	const n: Record<string, number> = {};
	for (const r of rows) n[r] = (n[r] ?? 0) + 1;
	return Object.fromEntries(Object.entries(n).sort());
};
const f = (r: FrameRecord, name: string) => field(r.decode, name);
const constant = (name: string) =>
	count(agent.map((r) => `type ${f(r, "header.type")}: ${f(r, name)}`));

/** Frames at one end that never show at the other. Captures are live, so cut both at the last shared frame. */
const hex = (r: FrameRecord) => r.frameHex ?? "";
const [a, t] = [agent.map(hex), target.map(hex)];
const minus = (x: string[], y: string[]) => {
	const left = new Map<string, number>();
	for (const h of y) left.set(h, (left.get(h) ?? 0) + 1);
	return x.filter((h) => {
		const n = left.get(h) ?? 0;
		left.set(h, n - 1);
		return n <= 0;
	}).length;
};

const lengthMismatch = agent.filter(
	(r) => Number(f(r, "header.length")) !== hex(r).length / 2,
).length;
const stops = agent.concat(target).filter((r) => !r.decode.ok).length;

const summary = {
	frames: { [AGENT]: agent.length, [TARGET]: target.length },
	"decoder stops": stops,
	"frame length differs from header.length": lengthMismatch,
	"only at one end": { [AGENT]: minus(a, t), [TARGET]: minus(t, a) },
	"by type, direction and destination": count(
		agent.map(
			(r) =>
				`type ${f(r, "header.type")} ${r.direction} to ${
					f(r, "ethernet.destination") === "01:80:c2:00:88:bf"
						? "multicast"
						: "unicast"
				}, route count ${f(r, "route.count")}, mode ${f(r, "route.mode?") ?? "-"}`,
		),
	),
	"header.flags": constant("header.flags"),
	"header.sequence": constant("header.sequence"),
	"header.hmac": constant("header.hmac"),
	"fragment.offset-and-flags": constant("fragment.offset-and-flags"),
	"route.pointer": constant("route.pointer"),
	"stream.type": constant("stream.type"),
	"stream.unknown": constant("stream.unknown"),
	"tlv tags": count(
		agent.flatMap((r) =>
			r.decode.fields
				.filter((x) => /^tlv\[\d+\]\.tag$/.test(x.name))
				.map((x) => `type ${f(r, "header.type")}: ${x.value}`),
		),
	),
};
writeFileSync(
	join(import.meta.dir, "control-census.json"),
	`${JSON.stringify(summary, null, "\t")}\n`,
);
console.log(JSON.stringify(summary, null, 1));

const streams = new Map<number, FrameRecord[]>();
for (const r of agent) {
	if (f(r, "header.type") !== 3) continue;
	const [src, dst] = [f(r, "data.source-port"), f(r, "data.destination-port")];
	const port = Number(src === 4 ? dst : src);
	streams.set(port, [...(streams.get(port) ?? []), r]);
}
const cut = ({ frameHex: _hex, ...r }: FrameRecord) => ({
	...r,
	decode: {
		...r.decode,
		fields: r.decode.fields.map((x) =>
			x.name === "data.payload"
				? { ...x, value: String(x.value).slice(0, 4), note: "first 2 bytes" }
				: x,
		),
	},
});
const kind = (rows: FrameRecord[]) => {
	const payload = rows.find((r) => f(r, "stream.type") === 2);
	const closed = rows.some((r) => f(r, "stream.type") === 4);
	return `${String(f(payload ?? (rows[0] as FrameRecord), "data.payload")).slice(2, 4)} ${closed ? "closed" : "open"}`;
};
const kept = new Map<string, FrameRecord[]>();
for (const rows of streams.values())
	if (!kept.has(kind(rows)) && kept.size < STREAMS_KEPT)
		kept.set(kind(rows), rows);
writeFileSync(
	join(import.meta.dir, "step-r1-streams.jsonl"),
	[...kept]
		.flatMap(([k, rows]) =>
			// The start, and the close at the end.
			[
				...rows.slice(0, FRAMES_PER_STREAM),
				...rows
					.slice(FRAMES_PER_STREAM)
					.filter((r) => f(r, "stream.type") === 4),
			].map((r) => ({ stream: k, ...cut(r) })),
		)
		.map((r) => `${JSON.stringify(r)}\n`)
		.join(""),
);
console.log("streams kept:", [...kept.keys()]);
