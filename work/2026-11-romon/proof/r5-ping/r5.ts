/**
 * R5: RoMON ping (port 1) and the pieces of a large data frame.
 *
 *   bun r5.ts ask       the agent pings: sizes, sequence, ports, failures
 *   bun r5.ts answer    the target answers frames of our own, sent as the
 *                       agent's while the agent's RoMON is off: what it
 *                       echoes, which ports there are, and how it joins the
 *                       pieces of one datagram
 *   bun r5.ts loops     two frames that both routers go on answering, 40 s;
 *                       each loop is stopped before the next
 *
 * Reads the captures of both ends. No session, and nothing else may run on the
 * link at the time. The frames of `ask` without a secret are kept whole:
 * routers fill a ping with zeros.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { readAuth } from "../../harness/auth.ts";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { labSecret } from "../../harness/lab-secrets.ts";
import {
	agent,
	change,
	type Json,
	type Machine,
	runPart,
	target,
	waitFor,
	write,
} from "../../harness/leg.ts";
import { isRomon } from "../../harness/overlay.ts";
import { framesFrom, type PcapFrame, pcapEnd } from "../../harness/pcap.ts";
import { macBytes, send } from "../r3-secrets/lab-r3.ts";

type Report = (row: Json) => void;
const [DATA, PING] = [3, 1];
/** Where the datagram id and, with one hop, the ports are. */
const [DATAGRAM, PAYLOAD] = [56, 70];
const [FRAGMENT, LAST] = [1, 2];
const UNKNOWN = "02:00:00:00:00:99";
const SECRET = { S: labSecret("romon-s1") };

const mark = (m: Machine) => pcapEnd(readFileSync(m.pcap));
/** Data frames on `m`'s end of the link since then. */
const dataFrames = (m: Machine, since: number): PcapFrame[] =>
	framesFrom(readFileSync(m.pcap), since).filter(
		(f) => isRomon(f.bytes) && f.bytes[14] === DATA,
	);
const idOf = async (m: Machine) =>
	((await m.rest.rest("GET", "/tool/romon")) as Record<string, string>)[
		"current-id"
	] ?? "";

interface Piece {
	from: "agent" | "target";
	bytes: number;
	datagram: number;
	offset: number;
	/** Bits 0 to 2 of the same word as the offset. */
	flags: number;
	source?: number;
	destination?: number;
	/** After the ports, or all of it in a later piece. */
	payload: string;
}
function piece(f: PcapFrame): Piece {
	const b = Buffer.from(f.bytes);
	const word = b.readUInt16BE(DATAGRAM + 2);
	const [offset, flags] = [word & 0xfff8, word & 7];
	const first = offset === 0;
	return {
		from: b.subarray(6, 12).equals(macBytes(agent.nic)) ? "agent" : "target",
		bytes: b.length,
		datagram: b.readUInt16BE(DATAGRAM),
		offset,
		flags,
		...(first
			? {
					source: b.readUInt16BE(PAYLOAD),
					destination: b.readUInt16BE(PAYLOAD + 2),
				}
			: {}),
		payload: b.subarray(first ? PAYLOAD + 4 : PAYLOAD).toString("hex"),
	};
}
/** Hex with its tail of zeros counted instead of written. */
const short = (hex: string) => {
	const kept = hex.replace(/(?:00)+$/, "");
	const zeros = (hex.length - kept.length) / 2;
	return zeros > 4 ? `${kept} + ${zeros} zeros` : hex;
};
const brief = ({ payload, ...p }: Piece) => ({ ...p, payload: short(payload) });

async function ping(args: Json): Promise<{ ms: number; answer: unknown }> {
	const t0 = performance.now();
	let answer: unknown;
	try {
		answer = await agent.rest.rest("POST", "/tool/romon/ping", args);
	} catch (e) {
		answer = String(e).replace(/^.*?: \d+ /, "");
	}
	return { ms: Math.round(performance.now() - t0), answer };
}

// ── ask ─────────────────────────────────────────────────────────────────
const kept: string[] = [];
async function ask(report: Report): Promise<void> {
	const id = await idOf(target);
	const run = async (case_: string, args: Json, keep = false) => {
		const since = mark(agent);
		const { ms, answer } = await ping(args);
		await Bun.sleep(150);
		const frames = dataFrames(agent, since);
		if (keep)
			for (const f of frames)
				kept.push(
					JSON.stringify({
						case: case_,
						...toFrameRecord(f, {
							nic: agent.nic,
							capturePoint: "romon-agent/ether2",
							t0: frames[0]?.t ?? 0,
						}),
					}),
				);
		report({
			case: case_,
			ms,
			answer,
			frames: frames.map((f) => brief(piece(f))),
			...(case_.startsWith("a secret on both")
				? { "digest fits": frames.map((f) => readAuth(f.bytes, SECRET).key) }
				: {}),
		});
	};
	await run("3 of the default size", { id, count: "3", interval: "100ms" }, true);
	for (const size of [4, 5, 1436, 1437, 1440, 1441, 2876, 2877, 3000])
		await run(
			`size ${size}`,
			{ id, count: "1", size: String(size) },
			[4, 5, 3000].includes(size),
		);
	for (const size of [16000, 32000, 48000, 64000, 65531, 65532, 65535]) {
		const [since, there] = [mark(agent), mark(target)];
		const { answer } = await ping({ id, count: "3", size: String(size) });
		await Bun.sleep(150);
		const sent = dataFrames(agent, since).map(piece);
		const count = (from: string, of: Piece[]) =>
			of.filter((p) => p.from === from).length;
		report({
			case: `size ${size}, three times`,
			answered: (answer as Json[]).at(-1)?.["received"],
			"frames sent, and seen at the target": [
				count("agent", sent),
				count("agent", dataFrames(target, there).map(piece)),
			],
			"frames of the answers": count("target", sent),
			"last piece": sent.filter((p) => p.from === "agent").map(brief).at(-1),
		});
	}
	{
		const since = mark(agent);
		const args = { id, count: "3", interval: "100ms" };
		await Promise.all([ping(args), ping(args), ping(args)]);
		await Bun.sleep(150);
		const asked = dataFrames(agent, since)
			.map(piece)
			.filter((p) => p.from === "agent");
		report({
			case: "three at once",
			"source port and sequence": asked.map((p) => [p.source, p.payload.slice(0, 8)]),
			datagrams: asked.map((p) => p.datagram),
		});
	}
	await run("an id nobody has", { id: UNKNOWN, count: "2" });
	await run("the agent's own id", { id: await idOf(agent), count: "1" });
	const under = async (
		case_: string,
		m: Machine,
		path: string,
		on: Json,
		off: Json,
	) => {
		await change(m, path, on, off);
		try {
			await run(case_, { id, count: "2" });
		} finally {
			await write(m, "POST", path, off);
		}
		await answers(id);
	};
	const romon = "/tool/romon/set";
	const [yes, no] = [{ enabled: "yes" }, { enabled: "no" }];
	await under("RoMON off on the agent", agent, romon, no, yes);
	await under("RoMON off on the target", target, romon, no, yes);
	const port = (disabled: string) => ({ numbers: "ether2", disabled });
	await under("the link down", target, "/interface/set", port("yes"), port("no"));
	const [on, off] = [{ secrets: SECRET.S }, { secrets: "" }];
	await under("a secret on the agent only", agent, romon, on, off);
	await change(agent, romon, on, off);
	await change(target, romon, on, off);
	await answers(id);
	await run("a secret on both, size 32", { id, count: "2" });
	await run("a secret on both, size 1437", { id, count: "1", size: "1437" });
}
/** Until the target answers again, or the next case is mixed. */
async function answers(id: string): Promise<void> {
	const up = await waitFor(
		async () => {
			const { answer } = await ping({ id, count: "1" });
			return Array.isArray(answer) && answer.at(-1)?.["received"] === "1";
		},
		20_000,
		300,
	);
	if (!up) throw new Error("r5: the target does not answer any more");
}

// ── answer ──────────────────────────────────────────────────────────────
const OURS = 0x1234;
const pattern = (n: number) =>
	Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + 1) & 0xff));
const ports = (source: number, destination: number, payload: Buffer) => {
	const b = Buffer.alloc(4);
	b.writeUInt16BE(source, 0);
	b.writeUInt16BE(destination, 2);
	return Buffer.concat([b, payload]);
};
/** Builds a piece of a datagram from the head of a ping the agent sent. */
async function framer() {
	const since = mark(agent);
	await ping({ id: await idOf(target), count: "1" });
	await Bun.sleep(200);
	const real = dataFrames(agent, since).find((f) => piece(f).from === "agent");
	if (!real) throw new Error("r5: no ping of the agent to copy");
	const head = Buffer.from(real.bytes).subarray(0, PAYLOAD);
	/** `word` is the offset with the flags. */
	return (body: Buffer, datagram = 0, word = 0): Buffer => {
		const b = Buffer.concat([head, body]);
		b.writeUInt16BE(b.length, 16);
		b.writeUInt16BE(datagram, DATAGRAM);
		b.writeUInt16BE(word, DATAGRAM + 2);
		return b;
	};
}

async function answer(report: Report): Promise<void> {
	const id = await idOf(target);
	const frame = await framer();
	const romon = "/tool/romon/set";
	await change(agent, romon, { enabled: "no" }, { enabled: "yes" });
	type Run = { sent: string; arrived: number; back: Piece[] };
	const run = async (
		sent: string,
		frames: Buffer[],
		waitMs = 250,
	): Promise<Run> => {
		const from = mark(target);
		send(target, frames);
		await Bun.sleep(waitMs);
		const seen = dataFrames(target, from).map(piece);
		const back = seen.filter((p) => p.from === "target");
		return { sent, arrived: seen.length - back.length, back };
	};
	const answered = async () =>
		(await run("", [frame(ports(OURS, PING, pattern(8)))])).back.length === 1;
	/**
	 * The target forgets the way to a router that is off after some seconds, so
	 * renew it first. Without an answer the way must be known afterwards too,
	 * or the silence says nothing.
	 */
	let renewed = 0;
	const tried = async (sent: string, go: () => Promise<Run>): Promise<Run> => {
		for (let i = 0; i < 4; i++) {
			if (i > 0 || performance.now() - renewed > 2000) {
				await write(agent, "POST", romon, { enabled: "yes" });
				await answers(id);
				await write(agent, "POST", romon, { enabled: "no" });
				renewed = performance.now();
			}
			const r = { ...(await go()), sent };
			if (r.back.length > 0 || (await answered())) return r;
		}
		throw new Error(`r5: ${sent}: the target lost the way back each time`);
	};
	for (const n of [0, 1, 3, 4, 8, 40]) {
		const payload = pattern(n);
		const r = await tried(`to port 1, ${n} bytes that are not zero`, () =>
			run("", [frame(ports(OURS, PING, payload))]),
		);
		report({
			...r,
			back: r.back.map(brief),
			"payload came back as sent": r.back[0]?.payload === payload.toString("hex"),
		});
	}
	for (const source of [0, 3, 0x7fff, 0x8000, 0x9234]) {
		const r = await tried(`to port 1 from port 0x${source.toString(16)}`, () =>
			run("", [frame(ports(source, PING, pattern(8)))]),
		);
		report({ ...r, back: r.back.map(brief) });
	}
	const open: Json = {};
	for (const port of [...Array(17).keys(), 100, 0x7fff, 0x8000, 0x8001, 0x8003, 0xffff]) {
		// Not a segment of any kind the stream layer knows: type 0xee.
		const body = Buffer.from(`ee00${"00".repeat(8)}`, "hex");
		const r = await tried(`port ${port}`, () =>
			run("", [frame(ports(OURS, port, body))], 120),
		);
		open[port] = r.back.map((p) => `${p.source}->${p.destination}, ${p.payload.length / 2} bytes`);
	}
	report({ case: "one datagram of 10 bytes to each port, and what came back", open });

	// Three pieces of 16, 16 and 8 bytes, ports included.
	const whole = ports(OURS, PING, pattern(36));
	const pieces = (datagram: number) => [
		frame(whole.subarray(0, 16), datagram, 0 | FRAGMENT),
		frame(whole.subarray(16, 32), datagram, 16 | FRAGMENT),
		frame(whole.subarray(32), datagram, 32 | FRAGMENT | LAST),
	];
	let datagram = 0x4000;
	const pick = (...order: number[]) => {
		datagram += 1;
		const all = pieces(datagram);
		return order.map((i) => all[i] as Buffer);
	};
	const mixed = () => {
		const [a, b] = [pieces(++datagram), pieces(++datagram)];
		return [a[0], b[0], b[1], a[1], a[2], b[2]] as Buffer[];
	};
	const JOIN: Array<[string, Buffer[]]> = [
		["three pieces in order", pick(0, 1, 2)],
		["last piece first", pick(2, 1, 0)],
		["middle piece last", pick(0, 2, 1)],
		["middle piece missing", pick(0, 2)],
		["last piece missing", pick(0, 1)],
		["first piece twice", pick(0, 0, 1, 2)],
		["two datagrams mixed", mixed()],
		["a whole one with offset 0 and both flags", [frame(ports(OURS, PING, pattern(8)), ++datagram, FRAGMENT | LAST)]],
		["a whole one with the last flag only", [frame(ports(OURS, PING, pattern(8)), ++datagram, LAST)]],
		["a whole one with bit 2", [frame(ports(OURS, PING, pattern(8)), ++datagram, 4)]],
		["a whole one with a datagram id", [frame(ports(OURS, PING, pattern(8)), ++datagram, 0)]],
	];
	for (const [case_, frames] of JOIN) {
		const r = await tried(case_, () => run("", frames));
		report({
			...r,
			back: r.back.map(brief),
			"payload came back whole": r.back.map((p) =>
				[pattern(36), pattern(8)].some((w) => w.toString("hex") === p.payload),
			),
		});
	}
	// How long a router keeps the pieces it has.
	for (const waitMs of [250, 500, 750, 1000, 1500, 2500]) {
		const r = await tried(
			`the last piece ${waitMs} ms after the others`,
			async () => {
				const [first, second, third] = pick(0, 1, 2) as Buffer[];
				await run("", [first, second] as Buffer[], waitMs);
				return run("", [third as Buffer]);
			},
		);
		report({ ...r, back: r.back.map(brief) });
	}
	// Large ones, a piece every 2 ms: the lab link drops bursts. The answer is
	// read as it leaves the target.
	const PIECE = 1440;
	for (const size of [16_000, 32_768, 65_000, 65_527, 65_528, 65_535]) {
		const body = ports(OURS, PING, pattern(size - 4));
		const r = await tried(`${size} bytes, ports included`, async () => {
			datagram += 1;
			const all: Buffer[] = [];
			for (let at = 0; at < size; at += PIECE)
				all.push(
					frame(
						body.subarray(at, at + PIECE),
						datagram,
						at | FRAGMENT | (at + PIECE >= size ? LAST : 0),
					),
				);
			const from = mark(target);
			send(target, all, 2);
			await Bun.sleep(250);
			const seen = dataFrames(target, from).map(piece);
			const back = seen.filter((p) => p.from === "target");
			return { sent: "", arrived: seen.length - back.length, back };
		});
		const whole_ = r.back.map((p) => p.payload).join("");
		report({
			sent: r.sent,
			"pieces sent": Math.ceil(size / PIECE),
			arrived: r.arrived,
			"pieces of the answer": r.back.length,
			"came back as sent": whole_ === body.subarray(4).toString("hex"),
		});
	}
	await write(agent, "POST", romon, { enabled: "yes" });
	await answers(id);
}

// ── loops ───────────────────────────────────────────────────────────────
async function loops(report: Report): Promise<void> {
	const id = await idOf(target);
	const frame = await framer();
	const romon = "/tool/romon/set";
	const inOneSecond = async () => {
		const from = mark(target);
		await Bun.sleep(1000);
		const of: Record<string, number> = {};
		for (const p of dataFrames(target, from).map(piece)) {
			const key = `${p.from} ${p.source}->${p.destination}, ${p.payload.length / 2} bytes`;
			of[key] = (of[key] ?? 0) + 1;
		}
		return of;
	};
	const stop = async () => {
		await change(agent, romon, { enabled: "no" }, { enabled: "yes" });
		await Bun.sleep(500);
		await write(agent, "POST", romon, { enabled: "yes" });
		await answers(id);
	};
	const CASES: Array<[string, number]> = [
		["one ping from a port the agent does not have", OURS],
		["one ping from port 1", PING],
	];
	for (const [case_, source] of CASES) {
		const before = await inOneSecond();
		const from = mark(target);
		try {
			send(target, [frame(ports(source, PING, pattern(8)))]);
			await Bun.sleep(1000);
			const frames = dataFrames(target, from);
			const of = frames.map(piece).map(brief);
			const last = frames.at(-1)?.t ?? 0;
			const soon = {
				"data frames": frames.length,
				"from the first to the last, ms": Math.round(
					(last - (frames[0]?.t ?? 0)) * 1000,
				),
			};
			const first = of.slice(0, 6);
			await Bun.sleep(8000);
			report({
				case: case_,
				first,
				"in one second, before": before,
				"in the first second": soon,
				"in one second, 9 s after it": await inOneSecond(),
			});
		} finally {
			await stop();
		}
		report({
			case: "after RoMON off and on at the agent",
			"in one second": await inOneSecond(),
		});
	}
	// Can a ping of the router itself start one? Its port closes when it ends.
	for (const interval of ["10ms", "20ms", "50ms"]) {
		const from = mark(target);
		const answers_: unknown[] = [];
		for (let i = 0; i < 10; i++) {
			const { answer } = await ping({ id, count: "1", interval });
			answers_.push(
				Array.isArray(answer) ? answer.at(-1)?.["received"] : answer,
			);
		}
		await Bun.sleep(500);
		const gone = dataFrames(target, from)
			.map(piece)
			.filter((p) => p.from === "agent" && p.payload === "");
		report({
			case: `10 pings with interval=${interval}`,
			received: answers_,
			"port-gone frames of the agent": gone.length,
			"in one second after": await inOneSecond(),
		});
		if (gone.length > 0) await stop();
	}
}

// ── running ─────────────────────────────────────────────────────────────
const name = process.argv[2] ?? "";
const PARTS: Record<string, [(r: Report) => Promise<void>, string[]]> = {
	ask: [
		ask,
		[
			`/tool/romon/ping id=${UNKNOWN} count=1 size=3000 interval=100ms`,
			"/tool/romon/set enabled=no",
			"/tool/romon/set secrets=PLACEHOLDER",
			"/interface/set numbers=ether2 disabled=yes",
		],
	],
	answer: [answer, ["/tool/romon/set enabled=no"]],
	loops: [loops, ["/tool/romon/set enabled=no"]],
};
const part = PARTS[name];
if (!part) throw new Error(`usage: r5.ts ${Object.keys(PARTS).join("|")}`);
await runPart({
	dir: import.meta.dir,
	leg: "r5",
	name,
	commands: part[1],
	snapshot: async () => {
		const romon = async (m: Machine) => {
			const r = (await m.rest.rest("GET", "/tool/romon")) as Record<string, string>;
			return { enabled: r["enabled"], "without secrets": r["secrets"] === "" };
		};
		const ether2 = (await target.rows("/interface")).find((r) => r["name"] === "ether2");
		return {
			agent: await romon(agent),
			target: await romon(target),
			"link port disabled": ether2?.["disabled"],
		};
	},
	body: part[0],
});
if (kept.length > 0)
	writeFileSync(join(import.meta.dir, "step-r5-frames.jsonl"), `${kept.join("\n")}\n`);
process.exit(0);
