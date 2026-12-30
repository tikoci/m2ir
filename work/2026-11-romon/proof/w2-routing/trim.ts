/**
 * Cut w2.ts's transcript to what the report cites: drop the bulk adds and
 * removes, and keep only the row count of long list replies.
 *
 *   bun trim.ts
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { TranscriptRecord } from "../../harness/relay.ts";

interface Entry {
	key: string;
	tcode: string;
	value: unknown;
}
const FILE = join(import.meta.dir, "step-w2.jsonl");
const [REQ_ID, CMD, ROWS] = ["0xff0006", "0xff0007", "0xfe0002"];
const [ADDOBJ, REMOVEOBJ] = [0xfe0005, 0xfe0006];
const ROWS_KEPT = 1;

const records = readFileSync(FILE, "utf8")
	.trim()
	.split("\n")
	.map((l) => JSON.parse(l) as TranscriptRecord);
const get = (r: TranscriptRecord, key: string) =>
	r.decode.ok
		? (r.decode.entries as Entry[]).find((e) => e.key === key)?.value
		: undefined;
const id = (r: TranscriptRecord) => `${r.session} ${get(r, REQ_ID)}`;
const sent = new Map(
	records.filter((r) => r.direction === "tx").map((r) => [id(r), r]),
);
const isBulk = (r: TranscriptRecord) => {
	const tx = r.direction === "tx" ? r : sent.get(id(r));
	const bulk = [ADDOBJ, REMOVEOBJ].includes(Number(tx && get(tx, CMD)));
	// w2.ts already left the bulk requests out, so their replies are orphans.
	return (
		(bulk && !/^S[23]/.test(tx?.note ?? "")) ||
		(tx === undefined && get(r, REQ_ID) !== undefined)
	);
};
const kept = records
	.filter((r) => !isBulk(r))
	.map((r) => {
		if (!r.decode.ok) return r;
		const entries = (r.decode.entries as Entry[]).map((e) =>
			e.key === ROWS && Array.isArray(e.value) && e.value.length > ROWS_KEPT
				? {
						...e,
						value: e.value.slice(0, ROWS_KEPT),
						"rows-in-reply": e.value.length,
					}
				: e,
		);
		return { ...r, decode: { ...r.decode, entries } };
	});
writeFileSync(FILE, kept.map((r) => `${JSON.stringify(r)}\n`).join(""));
console.log(`${records.length} records, ${kept.length} kept`);
