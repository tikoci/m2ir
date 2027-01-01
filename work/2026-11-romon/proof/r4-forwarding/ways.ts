// cspell:ignore pcaps
/**
 * What each end of the links sent in the last seconds of a running lab's
 * captures: see `sides` in ring.ts. For a run whose control file lacks it.
 *
 *   bun ways.ts <seconds back> <out.json> <what this was>
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isRomon } from "../../harness/overlay.ts";
import { parsePcap } from "../../harness/pcap.ts";
import { LINKS, type Link, type Mark, sides } from "./ring.ts";

const [back, out, what] = process.argv.slice(2);
if (!back || !out || !what)
	throw new Error("usage: ways.ts <seconds back> <out.json> <what this was>");
const files = Object.values(LINKS).flatMap(([a, an, b, bn]) => [
	a.pcaps[an] ?? "",
	b.pcaps[bn] ?? "",
]);
const frames = new Map(
	files.map((f) => [f, parsePcap(readFileSync(f)).frames] as const),
);
/** The last RoMON frame; the routers send others all the time. */
const end = Math.max(
	...[...frames.values()].map(
		(of) => of.findLast((f) => isRomon(f.bytes))?.t ?? 0,
	),
);
function startOf(file: string): number {
	let at = 24;
	for (const f of frames.get(file) ?? []) {
		if (f.t >= end - Number(back)) break;
		at += 16 + f.bytes.length;
	}
	return at;
}
const since = Object.fromEntries(
	Object.entries(LINKS).map(([l, [a, an, b, bn]]) => [
		l as Link,
		[startOf(a.pcaps[an] ?? ""), startOf(b.pcaps[bn] ?? "")],
	]),
) as Mark;
const seen = { what, ...sides(since) };
writeFileSync(join(import.meta.dir, out), `${JSON.stringify(seen, null, "\t")}\n`);
console.log(JSON.stringify(seen, null, 1));
process.exit(0);
