/** The logins of `s1.ts refused` on port 3: for each stream what follows the
 *  key exchange, as size sent by the agent > size of the answer (ms).
 *  bun lockout.ts <from> <to> */
import { AGENT, dec, load } from "./caps.ts";

const hms = (t: number) => new Date(t * 1000).toISOString().slice(11, 23);
const [from, to] = [process.argv[2] ?? "", process.argv[3] ?? ""];
interface S { t0: number; steps: string[]; pend?: { n: number; t: number }; k: number; close?: string }
const streams: S[] = [];
const by = new Map<number, S>();
for (const x of load("agent")) {
	if (hms(x.t) < from || hms(x.t) > to) continue;
	const d = dec(x.bytes);
	const g = d?.data?.stream;
	if (!d?.data || !g || (d.data.s !== 3 && d.data.d !== 3)) continue;
	const a = d.ethSrc === AGENT;
	const port = a ? d.data.s : d.data.d;
	if (g.t === 0) { if (!by.has(port) || by.get(port)?.close) { const s = { t0: x.t, steps: [], k: 0 }; by.set(port, s); streams.push(s); } continue; }
	const s = by.get(port);
	if (!s) continue;
	if (g.t === 4 && !s.close) s.close = a ? "A" : "T";
	if (g.t !== 2) continue;
	if (a) { s.k++; s.pend = { n: g.n, t: x.t }; }
	else if (s.pend) { if (s.k > 5) s.steps.push(`${s.pend.n}>${g.n} (${((x.t - s.pend.t) * 1000).toFixed(0)})`); s.pend = undefined; }
}
for (const s of streams) console.log(hms(s.t0), s.steps.slice(0, 6).join("  "), "close", s.close);
