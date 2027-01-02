// cspell:ignore pcaps
/**
 * The parts of r6b.ts without a node of ours: two routers talk, and the answer
 * is in the captures of both ends.
 */
import { readFileSync } from "node:fs";
import { agent, briefConnect, connect, type Json, type Machine, open, type Row, target } from "../../harness/leg.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import { plainText } from "../../harness/terminal.ts";
import { Dialog, winboxConsole } from "../s1-ssh/console.ts";

const SSH = 3;
const [DATA, ACK, CLOSE, RESET] = [2, 3, 4, 5];
interface Seen {
	/** Seconds, on the clock of this computer. */
	t: number;
	/** From the side that was asked, port 3 or 4. */
	service: boolean;
	port: number;
	type: number;
	seq: number;
	ack: number;
	n: number;
	hops: number;
	ranges: Array<[number, number]>;
}
const past = (x: number, from: number) => (x - from) | 0;
function seen(pcap: string, from: number): Seen[] {
	return framesFrom(readFileSync(pcap), from).flatMap((f) => {
		const b = Buffer.from(f.bytes);
		if (b.length < 84 || b.readUInt16BE(12) !== 0x88bf || b[14] !== 3) return [];
		const hops = b[54] ?? 0;
		// Two zero bytes come after an even number of hops.
		const at = 60 + hops * 10 + (hops % 2 === 0 ? 2 : 0);
		if (b.length < at + 14) return [];
		const [from, to] = [b.readUInt16BE(at), b.readUInt16BE(at + 2)];
		if (![3, 4].includes(from) && ![3, 4].includes(to)) return [];
		const n = b.readUInt16BE(16) - at - 14;
		return [
			{
				t: f.t,
				service: [3, 4].includes(from),
				port: [3, 4].includes(from) ? from : to,
				type: b[at + 4] ?? -1,
				seq: b.readUInt32BE(at + 6),
				ack: b.readUInt32BE(at + 10),
				n,
				hops,
				ranges: Array.from({ length: b[at + 4] === ACK ? Math.floor(n / 8) : 0 }, (_, i) => [
					b.readUInt32BE(at + 14 + i * 8),
					b.readUInt32BE(at + 18 + i * 8),
				]),
			},
		];
	});
}

// ── the longest segment ─────────────────────────────────────────────────
/** Look from now on; the result has both directions, each at its sender. */
export function longest(ring: boolean): () => Json {
	const marks = [agent, target].map((m) => pcapEnd(readFileSync(m.pcap)));
	return () => {
		const out: Json = { "hops in the frames": [], lab: ring ? "ring" : "pair" };
		const hops = new Set<number>();
		for (const [i, m] of [agent, target].entries()) {
			const sent = seen(m.pcap, marks[i] ?? 0).filter(
				(s) => s.type === DATA && s.service === (m === target),
			);
			for (const s of sent) hops.add(s.hops);
			const most = Math.max(...sent.map((s) => s.n));
			out[`from the ${m === target ? "target" : "agent"}`] = {
				"longest segment": most,
				"so long": sent.filter((s) => s.n === most).length,
				segments: sent.length,
				bytes: sent.reduce((n, s) => n + s.n, 0),
			};
		}
		out["hops in the frames"] = [...hops];
		return out;
	};
}

// ── what the link loses ─────────────────────────────────────────────────
/** Look from now on: frames of each router that the other's capture lacks. */
export function lostOnLink(): () => Json {
	const marks = [agent, target].map((m) => pcapEnd(readFileSync(m.pcap)));
	return () => {
		const all = [agent, target].map((m, i) =>
			framesFrom(readFileSync(m.pcap), marks[i] ?? 0).map((f) => Buffer.from(f.bytes).toString("hex")),
		);
		const out: Json = {};
		for (const [i, m] of [agent, target].entries()) {
			const own = m.nic.replaceAll(":", "");
			const there = new Map<string, number>();
			for (const h of all[1 - i] ?? []) there.set(h, (there.get(h) ?? 0) + 1);
			const sent = (all[i] ?? []).filter((h) => h.slice(12, 24) === own);
			const lost = sent.filter((h) => {
				const n = there.get(h) ?? 0;
				there.set(h, n - 1);
				return n <= 0;
			});
			out[m === target ? "from the target" : "from the agent"] = {
				frames: sent.length,
				"not in the other's capture": lost.length,
			};
		}
		return out;
	};
}

// ── a client that does not read ─────────────────────────────────────────
// The client is a WinBox terminal on the agent. The router holds its output
// back after 12 kB without an acknowledgement (terminal.yaml), so the ssh that
// runs in it can write no more. An ssh client of ours, stopped with a signal,
// took a megabyte and more before the agent noticed.
const LINES = 4000;
const idOf = async (m: Machine) =>
	((await m.rest.rest("GET", "/tool/romon")) as Row)["current-id"] ?? "";

export async function unread(report: (row: Json) => void): Promise<void> {
	for (const run of [1, 2])
		for (const stopMs of [0, 3000, 20_000]) await once(report, stopMs, run);
}
async function once(report: (row: Json) => void, stopMs: number, run: number): Promise<void> {
	const c = await winboxConsole("lab-agent");
	const size = () => c.output().length;
	const other = await open(`beside ${stopMs} ${run}`, agent, "lab-agent");
	try {
		const d = new Dialog(c);
		if ((await d.settle("open", 8000)) !== "agent") throw new Error(`r6b: ${d.at} after the login`);
		const marks = [agent, target].map((m) => pcapEnd(readFileSync(m.pcap)));
		await d.line(`/tool/romon/ssh address=${await idOf(target)} user=lab-target`);
		if (d.at === "trust") await d.line("y");
		if ((await d.password("lab-target")) !== "target") throw new Error(`r6b: ${d.at} at the target`);
		const before = size();
		await c.write(`:for i from=1 to=${LINES} do={:put "line $i 0123456789012345678901234567890123456789012345678901234567890"}\r`);
		const reading = async (done: () => boolean, ms: number) => {
			const end = performance.now() + ms;
			while (!done() && performance.now() < end) {
				await c.poll();
				await Bun.sleep(5);
			}
		};
		await reading(() => size() - before > 30_000, 5000);
		const t0 = Date.now() / 1000;
		// Another client of the same agent, which reads, in the same time.
		const asked = Bun.sleep(1000).then(() => connect(other, `beside ${stopMs} ${run}`));
		if (stopMs > 0) await Bun.sleep(stopMs);
		const last = new RegExp(`line ${LINES} 0`);
		const got = () => last.test(c.output().slice(-20_000));
		const back = () => /\[[^\]\s]*@\w+-agent\] >\s*$/.test(plainText(c.output().slice(-400)));
		await reading(() => got() || back() || c.closed(), 15_000);
		const link = await asked;
		await Bun.sleep(300);
		const [atAgent, atTarget] = [agent, target].map((m, i) =>
			seen(m.pcap, marks[i] ?? 0).filter((s) => s.port === SSH),
		) as [Seen[], Seen[]];
		const acks = atAgent.filter((s) => !s.service && s.type === ACK);
		// The longest time without a RoMON frame of any kind from the agent.
		const nic = Buffer.from(agent.nic.replaceAll(":", ""), "hex");
		const any = framesFrom(readFileSync(agent.pcap), marks[0] ?? 0).filter((f) => {
			const b = Buffer.from(f.bytes);
			return b.subarray(6, 12).equals(nic) && b.readUInt16BE(12) === 0x88bf && f.t > t0 - 1;
		});
		const silence = any
			.slice(1)
			.map((f, i) => ({ from: any[i]?.t ?? 0, to: f.t }))
			.reduce((x, y) => (y.to - y.from > x.to - x.from ? y : x));
		const ms = (t: number | undefined) => (t === undefined ? null : Math.round((t - silence.from) * 1000));
		const acked = acks.filter((s) => s.t <= silence.from).at(-1)?.ack ?? 0;
		const beyond = atTarget.filter(
			(s) => s.service && s.type === DATA && s.t > silence.from && s.t < silence.to && past(s.seq, acked) >= 0,
		);
		const sends = [...Map.groupBy(beyond, (s) => s.seq).values()];
		const toService4 = framesFrom(readFileSync(agent.pcap), marks[0] ?? 0).filter((f) => {
			const b = Buffer.from(f.bytes);
			return b.subarray(6, 12).equals(nic) && b[14] === 3 && b.length >= 84 && b.readUInt16BE(72) === 4 && b[74] === 0;
		});
		const resets = atAgent.filter((s) => s.type === RESET || s.type === CLOSE);
		report({
			case: `the client ${stopMs > 0 ? `does not read for ${stopMs} ms` : "reads all the time"}, run ${run}`,
			"the longest the agent sent no RoMON frame of any kind, ms": ms(silence.to),
			"from the start of that, data past the last ack": {
				"its start, the furthest": Math.max(-1, ...beyond.map((s) => past(s.seq, acked))),
				"times sent, the most": Math.max(0, ...sends.map((x) => x.length)),
				"ms to the last of it": ms(beyond.at(-1)?.t),
			},
			"ranges in the acks, the most": Math.max(0, ...acks.map((s) => s.ranges.length)),
			"closes and resets": Object.entries(
				Object.groupBy(resets, (s) => `${s.service ? "target" : "agent"} ${s.type === RESET ? "reset" : "close"}`),
			).map(([who, x]) => `${who} x${x?.length}, first at ${ms(x?.[0]?.t)} ms`),
			"a relay connect through the agent, asked 1000 ms after the client stopped": {
				...briefConnect(link),
				"its connect left the agent, ms": ms(toService4[0]?.t),
			},
			"all output came": got(),
			"back at the agent's prompt by itself": back(),
			"bytes the client got": size() - before,
		});
	} finally {
		await other.close();
		await c.close();
	}
}
