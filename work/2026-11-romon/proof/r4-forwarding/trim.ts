/**
 * The committed frames of R4, from the local ones r4.ts kept: each different
 * discovery frame once, all pings, and the first stream segments with their
 * payload written as 00.
 *
 *   bun trim.ts
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type FrameRecord, withoutPayload } from "../../harness/decode-pcap.ts";
import { LAB_DIR } from "../../harness/lab-secrets.ts";
import { decodeOverlay, field } from "../../harness/overlay.ts";

type Row = FrameRecord & { case: string; link: string };
const PER_LINK = 8;
const UPTIME = 4;
const out: string[] = [];
for (const part of ["hops", "relay", "paths"]) {
	const file = join(LAB_DIR, "transcripts/r4", `step-r4-${part}-frames.jsonl`);
	const rows = readFileSync(file, "utf8")
		.trimEnd()
		.split("\n")
		.map((l) => JSON.parse(l) as Row);
	const seen = new Map<string, number>();
	for (const row of rows) {
		const bytes = Buffer.from(row.frameHex ?? "", "hex");
		if (bytes.length === 0) throw new Error(`trim: a hashed frame in ${part}`);
		const type = field(row.decode, "header.type");
		if (part === "relay") {
			const n = seen.get(row.link) ?? 0;
			seen.set(row.link, n + 1);
			if (n >= PER_LINK) continue;
			const blank = withoutPayload(row, 0);
			row.frameHex = blank.toString("hex");
			row.decode = decodeOverlay(blank);
		} else if (type !== 3) {
			// A reply ends with its uptime, which is not a difference.
			const end = type === 2 ? bytes.length - UPTIME : bytes.length;
			const key = `${row.case} ${row.link} ${bytes.subarray(0, end).toString("hex")}`;
			if (seen.has(key)) continue;
			seen.set(key, 1);
		}
		out.push(JSON.stringify({ part, ...row }));
	}
}
writeFileSync(
	join(import.meta.dir, "step-r4-frames.jsonl"),
	`${out.join("\n")}\n`,
);
console.log(`${out.length} frames`);
