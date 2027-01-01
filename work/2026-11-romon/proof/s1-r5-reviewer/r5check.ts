/** R5 from the raw captures: datagram ids per router, piece lengths, big pings, loops. */
import { AGENT, dec, load } from "./caps.ts";

const hms = (t: number) => `${new Date(t * 1000).toISOString().slice(11, 23)}`;
for (const end of ["agent", "target"]) {
	const f = load(end);
	const ids: Record<string, string[]> = { A: [], T: [] };
	const sums = { plain: 0, badPiece: 0, whole: 0, wholeNonZero: 0, max: 0, wordBit2: 0, hopsNot1: 0, lenDiff: 0 };
	const markedDst: Record<string, number> = {};
	for (const x of f) {
		const d = dec(x.bytes);
		if (!d?.data) continue;
		const dt = d.data;
		const w = d.ethSrc === AGENT ? "A" : "T";
		if (dt.count !== 1) sums.hopsNot1++;
		if (d.total !== d.len) sums.lenDiff++;
		if (dt.word & 4) sums.wordBit2++;
		if (dt.word & 1) {
			sums.plain++;
			if (!(dt.word & 2) && dt.p.length + (dt.off ? 0 : 4) !== 1440) sums.badPiece++;
			if (dt.off === 0) ids[w]?.push(`${hms(x.t).slice(0, 8)} ${dt.id}`);
		} else {
			sums.whole++;
			sums.max = Math.max(sums.max, d.len);
			if (dt.id || dt.word) sums.wholeNonZero++;
			if (dt.s >= 0x8000 || dt.d >= 0x8000) { const k = `${w} ${dt.s >= 0x8000 ? "src" : "dst"} marked, n ${dt.p.length ? ">0" : 0}`; markedDst[k] = (markedDst[k] ?? 0) + 1; }
		}
	}
	console.log(end, sums, markedDst);
	for (const w of ["A", "T"]) console.log(w, "first pieces:", ids[w]?.join(" | "));
}
// The agent's port-gone frames to port 1, by burst: each burst is one short loop.
const bursts: Array<{ from: number; to: number; n: number }> = [];
for (const x of load("target")) {
	const d = dec(x.bytes);
	const s = d?.data;
	if (!d || !s || s.fl || d.ethSrc !== AGENT) continue;
	if (s.d !== 1 || s.s < 0x8000 || s.p.length > 0) continue;
	const last = bursts.at(-1);
	if (last && x.t - last.to < 0.05) {
		last.n++;
		last.to = x.t;
	} else bursts.push({ from: x.t, to: x.t, n: 1 });
}
for (const b of bursts)
	console.log(hms(b.from), `port-gone ${b.n} in ${((b.to - b.from) * 1000).toFixed(1)} ms`);
