/** Every port 3 stream of the lab, from the raw captures of both ends.
 *  bun s1conns.ts [<from> [<to>]] */
import { AGENT, dec, load } from "./caps.ts";

const TYPES = ["connect", "accept", "data", "ack", "close", "reset"];
const hms = (t: number) => new Date(t * 1000).toISOString().slice(11, 23);
const [from, to] = [process.argv[2] ?? "00", process.argv[3] ?? "99"];
interface C { port: number; t0: number; last: number; n: Record<string, number>; ends: string[]; max: number; uniq: number; re: number; ranges: number; bannerA?: string; bannerT?: string; keep: string[]; un: number }
const all: Record<string, C[]> = {};
for (const end of ["agent", "target"]) {
	const conns: C[] = [];
	const open = new Map<number, C>();
	const seen = new Map<C, Set<string>>();
	for (const x of load(end)) {
		const d = dec(x.bytes);
		const s = d?.data;
		if (!d || !s || s.fl || (s.s !== 3 && s.d !== 3)) continue;
		const w = d.ethSrc === AGENT ? "A" : "T";
		const port = (w === "A" ? s.s : s.d) & 0x7fff;
		if (!s.stream) { const c = open.get(port); if (c) c.ends.push(`${w} port-gone@${(x.t - c.t0).toFixed(3)}`); continue; }
		const g = s.stream;
		let c = open.get(port);
		if (g.t === 0 && w === "A" && (!c || c.ends.length > 0 || (c.n["T accept"] ?? 0) > 0)) {
			c = { port, t0: x.t, last: x.t, n: {}, ends: [], max: 0, uniq: 0, re: 0, ranges: 0, keep: [], un: 0 };
			open.set(port, c); conns.push(c); seen.set(c, new Set());
		}
		if (!c) continue;
		const k = `${w} ${TYPES[g.t] ?? g.t}`;
		c.n[k] = (c.n[k] ?? 0) + 1;
		if (g.u) c.un++;
		c.last = x.t;
		if (g.t === 4 || g.t === 5) c.ends.push(`${k}@${(x.t - c.t0).toFixed(3)}`);
		if (g.t === 0) c.keep.push((x.t - c.t0).toFixed(2));
		if (g.t === 2) {
			c.max = Math.max(c.max, g.n);
			const key = `${w}${g.seq}`;
			if (seen.get(c)?.has(key)) c.re++; else { seen.get(c)?.add(key); c.uniq++; }
		}
		if (g.t === 3 && g.n > 0) c.ranges++;
	}
	all[end] = conns;
}
for (const end of ["agent", "target"]) {
	console.log(`== ${end}: ${all[end]?.length} streams`);
	for (const c of all[end] ?? []) {
		if (hms(c.t0) < from || hms(c.t0) > to) continue;
		console.log(hms(c.t0), c.port, `dur ${(c.last - c.t0).toFixed(2)}`, Object.entries(c.n).map(([a, b]) => `${a}:${b}`).join(" "), `max ${c.max} resent ${c.re} ranges ${c.ranges} u!=0 ${c.un}`, c.ends.slice(0, 4).join(", "), (c.n["A connect"] ?? 0) > 1 ? `connects at ${c.keep.join(" ")}` : "");
	}
}
