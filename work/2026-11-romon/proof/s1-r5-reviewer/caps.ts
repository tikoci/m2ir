/** Offline overview of the two captures of this lab: RoMON data frames by burst.
 *  bun caps.ts <agent|target> index        one line per second with data frames
 *  bun caps.ts <agent|target> <from> <to>  every data frame between two times (s from the first frame) */
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { parsePcap } from "../../harness/pcap.ts";
export const END = process.argv[2] ?? "agent";
export const load = (end: string) =>
	parsePcap(readFileSync(`${homedir()}/.local/state/m2ir-romon/captures/romon-${end}-ether2-20261231T214634Z.pcap`)).frames;
export const AGENT = "02:46:80:1e:64:e3";
export function dec(bytes: Uint8Array) {
	const b = Buffer.from(bytes);
	if (b.length < 18 || b.readUInt16BE(12) !== 0x88bf) return null;
	const mac = (o: number) => b.subarray(o, o + 6).toString("hex").replace(/(..)(?!$)/g, "$1:");
	const type = b[14] as number;
	const base = { ethDst: mac(0), ethSrc: mac(6), type, flags: b[15] as number, total: b.readUInt16BE(16), len: b.length };
	if (type !== 3) return { ...base, data: null };
	const count = b[54] as number;
	const at = 60 + 10 * count + (count % 2 ? 0 : 2);
	const word = b.readUInt16BE(58);
	const off = word & 0xfff8;
	const body = b.subarray(at, base.total);
	const first = off === 0;
	const p = first ? body.subarray(4) : body;
	const [s, d] = first ? [body.readUInt16BE(0), body.readUInt16BE(2)] : [-1, -1];
	const stream = first && !(word & 1) && [3, 4].some((x) => s === x || d === x) && p.length >= 10
		? { t: p[0] as number, u: p[1] as number, seq: p.readUInt32BE(2), ack: p.readUInt32BE(6), n: p.length - 10 } : null;
	return { ...base, data: { src: mac(42), dst: mac(48), count, ptr: b[55] as number, id: b.readUInt16BE(56), word, off, fl: word & 7, s, d, p, stream } };
}
if (import.meta.main) {
	const f = load(END);
	const t0 = f[0]?.t ?? 0;
	console.log("frames", f.length, "first", new Date(t0 * 1000).toISOString(), "last", new Date((f.at(-1)?.t ?? 0) * 1000).toISOString());
	if (process.argv[3] === "index") {
		const sec = new Map<string, Map<string, number>>();
		for (const x of f) {
			const d = dec(x.bytes);
			if (!d) continue;
			const k = new Date(x.t * 1000).toISOString().slice(11, 19);
			const m = sec.get(k) ?? new Map();
			const dt = d.data;
			const port = !dt ? `type${d.type}` : dt.off || dt.fl ? "piece" : [1, 3, 4].find((q) => dt.s === q || dt.d === q) ?? "other";
			m.set(String(port), (m.get(String(port)) ?? 0) + 1);
			sec.set(k, m);
		}
		for (const [k, m] of sec) if ([...m.keys()].some((q) => !q.startsWith("type"))) console.log(k, [...m].map(([a, b]) => `${a}:${b}`).join(" "));
	} else {
		const day = new Date(t0 * 1000).toISOString().slice(0, 11);
		const [a, b] = [Date.parse(`${day}${process.argv[3]}Z`) / 1000, Date.parse(`${day}${process.argv[4]}Z`) / 1000];
		for (const x of f) {
			if (x.t < a || x.t > b) continue;
			const d = dec(x.bytes);
			if (!d) continue;
			const w = d.ethSrc === AGENT ? "A" : "T";
			const dt = d.data;
			console.log(new Date(x.t * 1000).toISOString().slice(11, 19) + (x.t % 1).toFixed(4).slice(1), w, `t${d.type}`, `len ${d.len}/${d.total}`,
				dt ? `id ${dt.id} off ${dt.off} fl ${dt.fl} ${dt.s}->${dt.d} n ${dt.p.length} ${dt.stream ? JSON.stringify(dt.stream) : dt.p.subarray(0, 12).toString("hex")}` : "");
		}
	}
}
