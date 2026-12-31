/**
 * The committed transcripts of T1, cut from the full ones, which stay in
 * LAB_DIR/transcripts/t1 (3.9 MB, mostly banners and test output in hex).
 *
 *   bun trim.ts
 *
 * Terminal bytes over 128 become their length and the first 32 of them. `flow`
 * ends with its first terminal, whose first 20 KB are whole, for the fixture.
 * An SSH host key fingerprint becomes as many `x`. `data` leaves out the long outputs and what acknowledged them.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { LAB_DIR } from "../../harness/lab-secrets.ts";
import type { TranscriptRecord } from "../../harness/relay.ts";

const PARTS = [
	...["login", "policy", "data", "flow", "close", "sessions", "resize"],
	...["prompts", "kinds"],
];
const [WHOLE, HEAD, KEPT] = [128, 32, 20_000];
const LONG_OUTPUT = Buffer.from("long output").toString("hex");
for (const part of PARTS) {
	const file = `step-t1-${part}.jsonl`;
	let left = part === "flow" ? KEPT : 0;
	const all = readFileSync(join(LAB_DIR, "transcripts/t1", file), "utf8")
		.trimEnd()
		.split("\n")
		.map((line) => JSON.parse(line) as TranscriptRecord);
	const end =
		part === "flow" ? all.findIndex((r) => r.note === "terminal close") : -1;
	const lines = (end < 0 ? all : all.slice(0, end + 1))
		.filter(
			(r) =>
				part !== "data" ||
				(!r.note?.startsWith("terminal acknowledge") &&
					(r.direction === "tx" ||
						!JSON.stringify(r.decode).includes(LONG_OUTPUT))),
		)
		.map((r) => {
			if (!r.decode.ok) throw new Error(`trim: undecoded record in ${file}`);
			for (const e of r.decode.entries as Array<{ key: string; value: unknown }>) {
				if (e.key !== "0x000002" || typeof e.value !== "string") continue;
				if (!e.value.startsWith("hex:")) continue;
				const bytes = (e.value.length - 4) / 2;
				const raw = Buffer.from(e.value.slice(4), "hex").toString("latin1");
				if (raw.includes("SHA256:"))
					e.value = `hex:${Buffer.from(
						raw.replace(/(?<=SHA256:)\S+/, (key) => "x".repeat(key.length)),
						"latin1",
					).toString("hex")}`;
				left -= bytes;
				// The other parts have prompts and echoes, which are short.
				if (left > 0 || bytes <= WHOLE) continue;
				e.value = `${(e.value as string).slice(0, 4 + 2 * HEAD)}... ${bytes} bytes`;
			}
			return `${JSON.stringify(r)}\n`;
		})
		.filter(Boolean);
	writeFileSync(join(import.meta.dir, file), lines.join(""));
	console.log(file, lines.length, "records");
}
