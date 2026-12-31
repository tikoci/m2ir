/**
 * The committed transcripts of W5, cut from the full ones, which stay in
 * LAB_DIR/transcripts/w5 (over 20 MB, mostly test output in hex).
 *
 *   bun trim.ts
 *
 * Terminal bytes over 128 become their length and the first 32 of them. An SSH
 * host key fingerprint becomes as many `x`.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { LAB_DIR } from "../../harness/lab-secrets.ts";
import type { TranscriptRecord } from "../../harness/relay.ts";

const [WHOLE, HEAD] = [128, 32];
for (const part of ["same", "ids", "rights", "ends"]) {
	const file = `step-w5-${part}.jsonl`;
	const all = readFileSync(join(LAB_DIR, "transcripts/w5", file), "utf8")
		.trimEnd()
		.split("\n")
		.map((line) => JSON.parse(line) as TranscriptRecord);
	const lines = all.map((r) => {
		if (!r.decode.ok) throw new Error(`trim: undecoded record in ${file}`);
		for (const e of r.decode.entries as Array<{ key: string; value: unknown }>) {
			if (e.key !== "0x000002" || typeof e.value !== "string") continue;
			if (!e.value.startsWith("hex:")) continue;
			const raw = Buffer.from(e.value.slice(4), "hex")
				.toString("latin1")
				.replace(/(?<=SHA256:)\S+/g, (key) => "x".repeat(key.length));
			const hex = Buffer.from(raw, "latin1").toString("hex");
			e.value =
				raw.length <= WHOLE
					? `hex:${hex}`
					: `hex:${hex.slice(0, 2 * HEAD)}... ${raw.length} bytes`;
		}
		return `${JSON.stringify(r)}\n`;
	});
	writeFileSync(join(import.meta.dir, file), lines.join(""));
	console.log(file, lines.length, "records");
}
