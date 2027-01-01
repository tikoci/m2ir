// cspell:ignore acking srtt pcaps seg
/**
 * R6b: what R6 left open about streams (leg-r6b.yaml has what we expected).
 *
 *   bun r6b.ts loss | loss-link | gap | open | open-resend | open-arrive | open-close | open-window
 *              | wrap | wrap-in | hops | unread
 *
 * `bun r6b.ts <part> 2` runs a part again and writes control-<part>-2.json; parts
 * that have two runs of each case in them need no second run.
 *
 * All but the last two put nodes of ours on the link (streams.ts). `hops` runs
 * on both labs, the pair and the ring. Writes control-<part>.json, and
 * step-r6b-<part>.jsonl with the frames of some streams. Times are those at
 * which a frame left its router.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { encStr } from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { CMD_GET } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { MIDDLE } from "../../harness/lab.ts";
import { recordedMachines } from "../../harness/lab-machines.ts";
import { LAB_DIR, labSecret } from "../../harness/lab-secrets.ts";
import {
	add,
	agent,
	change,
	type Json,
	machine,
	mustOpen,
	open,
	runPart,
	target,
} from "../../harness/leg.ts";
import type { Segment, Stream } from "../../harness/node.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import { type AgentSession, connectFields, linkPath } from "../../harness/relay.ts";
import { longest, lostOnLink, unread } from "./routers.ts";
import {
	ACCEPT,
	ACK,
	a,
	alive,
	answerConnects,
	answers,
	b,
	CLOSE,
	CONNECT,
	DATA,
	gaps,
	idOf,
	keep,
	keptFrames,
	lines,
	named,
	overSsh,
	past,
	pipe,
	quiet,
	RESET,
	Receiver,
	reliable,
	replies,
	seek,
	served,
	start,
	startWire,
	TOP,
	toTarget,
	wire,
} from "./streams.ts";

type Report = (row: Json) => void;

const ring = recordedMachines().some((m) => m.name === MIDDLE);
const routers = { agent, target, ...(ring ? { middle: machine(MIDDLE) } : {}) };

// ── a link that loses nothing ───────────────────────────────────────────
const QUEUE = "/queue/interface/set";
const TYPE = "/queue/type";
const [HARDWARE, SOFTWARE, LONG] = ["only-hardware-queue", "ethernet-default", "r6b-long"];
const LONG_TYPE = { name: LONG, kind: "pfifo", "pfifo-limit": "2000" };
/** Give each router, or `who`, a queue for 2000 packets on its links. */
async function queues(who = Object.values(routers)): Promise<void> {
	for (const m of who) {
		await add(m, TYPE, LONG_TYPE);
		for (const nic of ring && m.name === MIDDLE ? ["ether2", "ether3"] : ["ether2"])
			await change(m, QUEUE, { numbers: nic, queue: LONG }, { numbers: nic, queue: HARDWARE });
	}
}
const counters = async () => {
	const i = (await target.rows("/interface")).find((x) => x["name"] === "ether2");
	return { dropped: Number(i?.["tx-queue-drop"]), sent: Number(i?.["tx-packet"]) };
};
async function loss(report: Report) {
	const once = async (queue: string, run: number) => {
		const [mark, before] = [pcapEnd(readFileSync(target.pcap)), await counters()];
		const [from, t0] = [b.frames.length, performance.now()];
		let r: Receiver | undefined;
		const result = await overSsh(
			lines(3000),
			async (into) => {
				const s = toTarget();
				s.onData = into;
				r = new Receiver(s);
				reliable(s);
				await s.open();
				return s;
			},
			20_000,
		);
		const s = Math.round((performance.now() - t0) / 100) / 10;
		// The counters of an interface are not read anew all the time.
		await quiet(2000);
		const now = await counters();
		const captured = framesFrom(readFileSync(target.pcap), mark).filter((f) => {
			const x = Buffer.from(f.bytes);
			return x.subarray(0, 6).equals(b.id) && x[14] === 3;
		}).length;
		const sends = [...(r as Receiver).sends.values()].map((x) => x.length);
		report({
			case: `${queue}, run ${run}`,
			"tx-queue-drop of the target's ether2, more": now.dropped - before.dropped,
			"tx-packet, more": now.sent - before.sent,
			"data frames to the node in the target's capture": captured,
			"data frames the node got": b.frames.slice(from).filter((f) => f.frame[14] === 3).length,
			segments: sends.length,
			"came more than once": sends.filter((n) => n > 1).length,
			...result,
			s,
			"reset came": (r as Receiver).s.of(RESET).length > 0,
		});
	};
	for (const run of [1, 2]) await once(HARDWARE, run);
	await change(target, QUEUE, { numbers: "ether2", queue: SOFTWARE }, { numbers: "ether2", queue: HARDWARE });
	// A new queue starts its counters again.
	await quiet(3000);
	for (const run of [1, 2]) await once(SOFTWARE, run);
	await queues([target]);
	await quiet(3000);
	for (const run of [1, 2]) await once(LONG, run);
}

// ── the limit of 8 ranges ───────────────────────────────────────────────
/**
 * Output in three parts, slow enough that each line is a segment and nothing
 * waits for room. `up`: 40 lines, each acknowledged 1 s late, which makes srtt
 * long. `gaps`: 30 lines, then 9 that we lose with one between each two; the
 * acks wait until all are there, and then srtt falls. `tail`: 5 lines behind
 * the last gap, in a ninth run.
 */
const BEFORE = 30;
const GAPS = BEFORE + 17;
const SCRIPT = [
	':local x "0123456789012345678901234567890123456789"',
	":delay 1500ms",
	":for i from=1 to=40 do={:put $x; :delay 20ms}",
	":delay 1500ms",
	`:for i from=1 to=${GAPS} do={:put $x; :delay 10ms}`,
	":delay 20ms",
	":for i from=1 to=5 do={:put $x; :delay 10ms}",
	":delay 14s",
	":for i from=1 to=20 do={:put $x}",
].join("; ");
const LINES = 40 + GAPS + 5 + 20;
const isGap = (i: number) => i >= BEFORE && (i - BEFORE) % 2 === 0;

async function gap(report: Report) {
	/** ms from the first gap to our test, as the cases with 8 ranges had it. */
	const tests: number[] = [];
	const one = async (name: string, max: number, loseSends: number) => {
		let [part, last, count, begun] = [0, performance.now(), 0, 0];
		const [gaps_, tail] = [[] as number[], [] as number[]];
		let result: Json = {};
		let stream: Stream | undefined;
		const output = await overSsh(
			SCRIPT,
			async (into) => {
				const s = toTarget();
				stream = s;
				if (max > 8 || loseSends === 99)
					keep(s, name, (type, seq, _, data) =>
						type === DATA
							? seq === gaps_.at(-1) || seq === tail[0]
							: type !== ACK || (data.length > 0 && ++acks <= 40 && acks % 8 === 0),
					);
				let acks = 0;
				s.onData = into;
				const ack = () => Receiver.prototype.ack.call(r);
				const r = new Receiver(s, max, (seg, sends) => {
					const now = performance.now();
					skew = Math.max(skew, seg.ms - now);
					if (sends === 1 && past(seg.seq, s.expected) >= 0) {
						const silence = now - last;
						last = now;
						if (part < 2 ? silence > 1000 : part === 2 && count === GAPS) {
							part++;
							count = 0;
						}
						if (part === 2 && isGap(count)) {
							gaps_.push(seg.seq);
							if (gaps_.length === 9) queueMicrotask(ack);
						}
						if (part === 2 && count === 0) begun = now;
						if (part === 3) tail.push(seg.seq);
						count++;
					}
					return part >= 2 && part < 4 && gaps_.includes(seg.seq) && sends <= loseSends;
				});
				r.ack = () => {
					if (part === 1) {
						const upTo = s.expected;
						setTimeout(() => s.send(ACK, 0, upTo), 1000);
					} else if (part !== 2 || gaps_.length === 9) ack();
				};
				const sendsOf = (q: number) => r.sends.get(q) ?? [];
				const timer = setInterval(async () => {
					if (part !== 3 || loseSends < 11) return;
					const eleventh = tail.map((q) => sendsOf(q)[10]).find(Boolean);
					const first = sendsOf(gaps_[0] ?? 0)[0]?.ms ?? 0;
					// The last wait of a segment is 1 s, and 60 ms are to be sure.
					const due =
						max > 8
							? performance.now() - begun > Math.max(...tests)
							: eleventh && wall(eleventh) > 1060;
					if (!due) return;
					clearInterval(timer);
					part = 4;
					if (max === 8) tests.push(performance.now() - begun);
					const clock = clockNow();
					result = {
						"at our test, ms after the first gap": Math.round(clock - first),
						"sends of the gaps": gaps_.map((q) => sendsOf(q).length),
						"ms since their last": gaps_.map((q) => Math.round(clock - (sendsOf(q).at(-1)?.ms ?? 0))),
						"sends of the tail": tail.map((q) => sendsOf(q).length),
						"ms since its last": tail.map((q) => Math.round(clock - (sendsOf(q).at(-1)?.ms ?? 0))),
						runs: r.runs().length,
					};
					const got = await replies(s, () => r.recover());
					result["then all is taken and acknowledged, and it sends"] = got;
				}, 5);
				await s.open();
				return s;
			},
			25_000,
		);
		const all = (q: number) => (stream as Stream).of(DATA).filter((d) => d.seq === q);
		report({
			case: name,
			"gaps, and segments behind the last": [gaps_.length, tail.length],
			"ms between the sends of the last gap": gaps(all(gaps_.at(-1) ?? 0)),
			"ms between the sends of the first behind it": gaps(all(tail[0] ?? 0)),
			"the most sends of one of those": Math.max(...tail.map((q) => all(q).length)),
			...result,
			[`lines of ${LINES}`]: output.lines,
			error: output.error,
			"reset came": (stream as Stream).of(RESET).length > 0,
		});
	};
	const both = (name: string, max: number, n: number) =>
		[1, 2].map((run) => one(`${name}, run ${run}`, max, n));
	await Promise.all([
		...both("8 ranges, the gaps lost each time", 8, 99),
		...both("8 ranges, the gaps lost 9 times", 8, 9),
	]);
	await Promise.all(both("all runs named, the gaps lost each time", 1000, 99));
}
/** The clock of wire.py, whose times the segments have. */
let skew = Number.NEGATIVE_INFINITY;
const clockNow = () => performance.now() + skew;
const wall = (s: Segment) => clockNow() - s.ms;

// ── the router as the one that opens ────────────────────────────────────
let session: AgentSession;
/** Ask the agent for a link to our node. Its password goes to nobody. */
async function connectToNode(note: string): Promise<Json> {
	const c = await session.connect(
		connectFields({
			romonId: idOf(a),
			user: "lab-target",
			pass: labSecret("lab-target"),
		}),
		{ note, timeoutMs: 20_000 },
	);
	return {
		status: c.status,
		...(c.status === "open" ? { "logged in": c.loggedIn, "low byte of the link": c.link & 0xff } : {}),
		...(c.status === "refused" ? { errno: `0x${c.errno?.toString(16)}`, errstr: c.errstr } : {}),
		ms: c.ms,
	};
}
/** One connect of the agent at a time, with the client's result. */
async function opened(note: string): Promise<{ c: Segment; client: Promise<Json> }> {
	const asked = Promise.withResolvers<Segment>();
	answerConnects(asked.resolve);
	const client = connectToNode(note);
	return { c: await asked.promise, client };
}
const login = async () => {
	session = await open("agent", agent, "lab-agent");
};
/** A stream of the agent, opened, with its first data taken. */
async function greeted(scene?: string): Promise<{ s: Stream; client: Promise<Json> }> {
	const { c, client } = await opened("greeted");
	const s = served(c);
	if (scene) keep(s, scene);
	s.accept(c);
	await s.until((x) => x.of(DATA).length > 0, 3000);
	await quiet(50);
	return { s, client };
}

async function openPart(report: Report) {
	await login();
	const case_ = async (name: string, act: (s: Stream, c: Segment) => Promise<Json>) => {
		const { c, client } = await opened(name);
		const s = served(c);
		s.got.push(c);
		s.meet(c.seq);
		keep(s, name);
		const row = await act(s, c);
		return async () => report({ case: name, ...row, client: await client });
	};
	const connects = (s: Stream) => ({
		connects: s.of(CONNECT).length,
		"ms between them": gaps(s.of(CONNECT)),
		"all with one number": s.of(CONNECT).every((x) => x.seq === s.peerFirst && x.ack === 0),
	});
	for (const done of [
		await case_("no answer", async (s, c) => {
			await quiet(5600);
			return {
				...connects(s),
				"an accept after that gets": await replies(s, () => s.accept(c)),
			};
		}),
		await case_("an accept for a number that is 1 too high", async (s) => {
			s.send(ACCEPT, s.first, s.peerFirst + 1);
			await quiet(5600);
			return { ...connects(s), others: named(s.got.filter((x) => x.type !== CONNECT)) };
		}),
		await case_("a reset with numbers that fit nothing", async (s) => {
			s.send(RESET, 111, 222);
			await quiet(1500);
			return connects(s);
		}),
		await case_("an accept, and no answer to the login", async (s, c) => {
			s.accept(c);
			await quiet(1500);
			const got = named(s.got);
			s.send(RESET, 0, 0);
			return { "came in 1.5 s": got };
		}),
		await case_("the accept three times, the last with another number", async (s, c) => {
			const first = await answers(s, () => s.accept(c));
			const again = await answers(s, () => s.accept(c));
			const other = await answers(s, () => s.send(ACCEPT, s.first + 5, s.peerFirst));
			const bare = (all: Segment[]) =>
				all.map((x) =>
					x.type === ACK && x.seq === s.peerFirst && x.ack === s.first
						? "the ack of the opening"
						: named([x])[0],
				);
			s.send(RESET, 0, 0);
			return { first: bare(first), again: bare(again), "other number": bare(other) };
		}),
	])
		await done();
}

/** The gaps the code makes from a smoothed round trip, in ms times 1024. */
const waits = (srtt: number, n = 10) =>
	Array.from({ length: n }, (_, i) =>
		10 * Math.min(100, Math.floor((Math.floor(((srtt + (srtt >> 1)) * 2 ** i + 1023) / 1024) + 9) / 10) + 1),
	);
const START = 10 * 1024;
const after = (srtt: number, ms: number) => srtt + ms * 64 - (srtt >> 4);

async function openResend(report: Report) {
	await login();
	// The agent's login: its key, and its proof once the target has answered.
	const one = async (hold: number | null, c: Segment, client: Promise<Json>) => {
		const s = served(c);
		s.acking = false;
		if (hold === null) keep(s, "data that is never acknowledged");
		if (hold === 300) keep(s, "the first data acknowledged after 300 ms");
		s.accept(c);
		await s.until((x) => x.of(DATA).length > 0, 2000);
		const greeting = s.of(DATA)[0] as Segment;
		if (hold !== null) {
			await quiet(hold);
			s.ack();
			// An answer of the right size: it checks the proof after sending its own.
			s.write(frame(49));
			await s.until((x) => x.of(DATA).some((d) => d.seq !== greeting.seq), 2000);
		}
		const first = hold === null ? greeting : s.of(DATA).find((d) => d.seq !== greeting.seq);
		await quiet(10_500);
		const same = s.of(DATA).filter((d) => d.seq === first?.seq);
		const [seen, expected] = [gaps(same), waits(hold === null ? START : after(START, hold))];
		report({
			case:
				hold === null
					? "no segment is ever acknowledged"
					: `the first segment is acknowledged after ${hold} ms, the next never`,
			"sent, times": same.length,
			"ms between": seen,
			"by the formula": expected,
			"largest difference, ms": Math.max(...expected.map((e, i) => Math.abs(e - (seen[i] ?? 0)))),
			"close or reset came": s.of(CLOSE, RESET).length,
			"an ack 10.5 s after the first gets": await replies(s, () => s.ack()),
			client: await client,
		});
	};
	const all: Promise<void>[] = [];
	for (const hold of [null, 1, 100, 300, 1000, 3000]) {
		const { c, client } = await opened(`hold ${hold}`);
		all.push(one(hold, c, client));
	}
	await Promise.all(all);
}
/** A chunk of the login, tag 06, with a point of small order in it. */
const frame = (n: number) => {
	const f = Buffer.alloc(n + 2);
	f[0] = n;
	f[1] = 6;
	f[2 + 31] = 9;
	return f;
};

async function openArrive(report: Report) {
	await login();
	const at = (s: Stream, x: number) => (x - s.next) >>> 0;
	const put = (s: Stream, offset: number, n: number) =>
		answers(s, () => s.send(DATA, s.next + offset, s.expected, Buffer.alloc(n, 0x41)), 150);
	const show = (s: Stream, got: Segment[]) => {
		const acks = got.filter((x) => x.type === ACK);
		const d = acks.at(-1)?.data ?? Buffer.alloc(0);
		return {
			acks: acks.length,
			"next byte moved by": acks.at(-1) ? at(s, acks.at(-1)?.ack ?? 0) : null,
			ranges: Array.from({ length: d.length / 8 }, (_, i) => [
				at(s, d.readUInt32BE(i * 8)),
				at(s, d.readUInt32BE(i * 8 + 4)),
			]),
		};
	};
	for (const offset of [69_631, 69_632, 69_633, 80_000]) {
		const { s } = await greeted(`data ${offset} past the next byte`);
		report({ case: `8 bytes, ${offset} past the next byte`, ...show(s, await put(s, offset, 8)) });
		s.send(RESET, 0, 0);
	}
	const { s } = await greeted("runs of data that are not in order");
	for (let i = 10; i >= 1; i--) {
		const got = await put(s, i * 100, 10);
		if (i < 3) report({ case: `run ${11 - i} of 10, from the far end on`, ...show(s, got) });
	}
	report({ case: "one of them again", ...show(s, await put(s, 100, 10)) });
	report({ case: "one that overlaps another by 5", ...show(s, await put(s, 105, 10)) });
	report({ case: "one that joins two runs", ...show(s, await put(s, 110, 90)) });
	report({ case: "no data, far past", ...show(s, await put(s, 5000, 0)) });
	s.send(RESET, 0, 0);
	// The start of a login answer: the agent's service waits for the rest.
	const { s: t } = await greeted("data that was taken, again");
	const first = t.next;
	t.write(frame(49).subarray(0, 14));
	await quiet(200);
	t.next = first;
	report({ case: "bytes that were taken, again", ...show(t, await put(t, 0, 14)) });
	report({ case: "the same, and 4 new bytes after them", ...show(t, await put(t, 0, 18)) });
	t.send(RESET, 0, 0);
}

async function openClose(report: Report) {
	await login();
	const x = await greeted("we close, again and again");
	const first = await answers(x.s, () => x.s.close(), 200);
	const rest: string[][] = [];
	for (let i = 0; i < 7; i++) rest.push(await replies(x.s, () => x.s.close(), 600));
	report({
		case: "we close, then again each 0.6 s",
		answers: named(first),
		"its numbers are the first ones": first.every(
			(s) => s.seq === x.s.peerFirst && s.ack === x.s.first,
		),
		"to the others": rest.map((r) => r.join(" ") || "nothing"),
		client: await x.client,
	});
	const w = await greeted();
	report({
		case: "a close with another number",
		answers: [
			await replies(w.s, () => w.s.send(CLOSE, w.s.first + 1, w.s.peerFirst)),
			await replies(w.s, () => w.s.send(CLOSE, w.s.first, w.s.peerFirst + 1)),
		],
		"still there": await alive(w.s),
	});
	const r = await greeted("a reset with numbers that fit nothing");
	report({
		case: "a reset with numbers that fit nothing",
		answers: await replies(r.s, () => r.s.send(RESET, 111, 222)),
		"still there": await alive(r.s),
		client: await r.client,
	});
	// Answers to its login that are none: the service ends the stream.
	const refuse = async (s: Stream, hear: boolean) => {
		s.acking = hear;
		const before = s.expected;
		s.write(frame(49));
		await s.until((y) => past(y.expected, before) > 0, 1000);
		s.send(DATA, s.next, hear ? s.expected : before, frame(32));
	};
	const theirs = await greeted("the agent closes and gets no answer");
	const unheard = await greeted("the agent has data that is never acknowledged, and its service ends");
	await Promise.all([refuse(theirs.s, true), refuse(unheard.s, false)]);
	await quiet(11_500);
	const closes = theirs.s.of(CLOSE);
	report({
		case: "the agent closes and we do not answer",
		closes: closes.length,
		"ms between": gaps(closes),
		"its numbers are the first ones": closes.every(
			(s) => s.seq === theirs.s.peerFirst && s.ack === theirs.s.first,
		),
		"an ack after that gets": await replies(theirs.s, () => theirs.s.ack()),
		client: await theirs.client,
	});
	const last = unheard.s.of(DATA).at(-1)?.seq;
	report({
		case: "the same with its last data never acknowledged",
		"that data sent, times": unheard.s.of(DATA).filter((d) => d.seq === last).length,
		closes: unheard.s.of(CLOSE).length,
		"an ack after that gets": await replies(unheard.s, () => unheard.s.ack()),
		client: await unheard.client,
	});
}

/** `n` requests to the target at once, each with 1000 bytes it does not know. */
async function flood(link: number, n = REQUESTS): Promise<number> {
	const all = await Promise.all(
		Array.from({ length: n }, () =>
			session.request(linkPath(link, [24, 1]), CMD_GET, [encStr(0x7777, "x".repeat(1000))], {
				note: "flood",
				timeoutMs: 20_000,
			}),
		),
	);
	return all.filter((o) => o.status === "ok").length;
}
const REQUESTS = 100;
async function openWindow(report: Report) {
	await queues();
	await login();
	for (const run of [1, 2]) {
		const made = Promise.withResolvers<Awaited<ReturnType<typeof pipe>>>();
		answerConnects((c) => made.resolve(pipe(c)));
		const c = await session.connect(
			connectFields({
				romonId: idOf(a),
				user: "lab-target",
				pass: labSecret("lab-target"),
			}),
			{ note: "through our node" },
		);
		if (c.status !== "open") throw new Error(`r6b: no link through the node, ${c.status}`);
		const { s, r } = await made.promise;
		let [top, held, count] = [0, 0, 0];
		const take = s.take.bind(s);
		const began = s.expected;
		s.take = (seg) => {
			take(seg);
			if (!held && past(s.expected, began) > 20_000) {
				held = s.expected;
				r.holding = true;
				setTimeout(() => {
					r.holding = false;
					held = -1;
					r.ack();
				}, 1500);
			} else if (r.holding && seg.type === DATA) {
				count++;
				top = Math.max(top, past(seg.seq + seg.data.length, held));
			}
		};
		const ok = await flood(c.link, 130);
		report({
			case: `130 requests, 1.5 s without an ack, run ${run}`,
			"bytes past the acknowledged one": top,
			"segments in that time, sent again or not": count,
			"longest segment": Math.max(...s.of(DATA).map((d) => d.data.length)),
			replies: ok,
			"ended by": named(s.of(CLOSE, RESET)).at(-1) ?? "nobody",
		});
	}
}

// ── numbers that pass 2^32 ──────────────────────────────────────────────
const OUTPUT = 6000;
async function wrap(report: Report) {
	type Lose = "none" | "before" | "after";
	await queues([target]);
	const one = async (lose: Lose, near: boolean, run: number) => {
		let hit: number | undefined;
		let r: Receiver | undefined;
		let [lostSends, kept] = [1, 0];
		let found: Json = {};
		let looked: Json = {};
		const prepare = (into: (d: Buffer) => void) => (s: Stream) => {
			s.onData = into;
			/** Where the numbers pass 2^32, or the same place on another stream. */
			const edge = near ? 0 : (s.peerFirst + 150_000) >>> 0;
			/** When all before the lost one was there, and we acknowledged it. */
			let reached = 0;
			r = new Receiver(s, 8, (seg, sends) => {
				const d = past(seg.seq, edge);
				const end = d + seg.data.length;
				if (hit === undefined)
					if ((lose === "before" && d > -6000 && end <= 0) || (lose === "after" && d >= 0 && d < 6000)) {
						hit = seg.seq;
						// Long after every resend, and before ssh is ended.
						setTimeout(async () => {
							looked = {
								"13 s later, still there": await alive(s),
								"bytes past the lost one by then": past(
									Math.max(...[...(r?.sends.keys() ?? [])].map((q) => past(q, seg.seq))),
									0,
								),
							};
						}, 13_000);
					}
				if (!reached && s.expected === hit) reached = performance.now();
				if (seg.seq !== hit) return false;
				if (lose === "before") return sends === 1;
				// Until 2.5 s after the ack for all before it: copies that the target had
				// sent before that ack wait in its queue for up to 2 s.
				const gone = !reached || performance.now() < reached + 2500;
				if (gone) lostSends = sends;
				return gone;
			});
			reliable(s);
		};
		const result = await overSsh(
			lines(OUTPUT),
			async (into) => {
				if (near) {
					const f = await seek(TOP - 400_000, TOP - 30_000, 60_000, prepare(into));
					found = { "connects until then": f.tries, "s": Math.round(f.ms / 1000) };
					if (lose !== "none")
						keep(
							f.s,
							`a segment ${lose} 2^32 lost`,
							(type, seq, ack) =>
								(type === DATA ? seq === hit || seq < 800 || seq > TOP - 800 : type !== ACK || past(ack, 0) > -3000 && past(ack, 0) < 3000) &&
								++kept <= 200,
						);
					return f.s;
				}
				const s = toTarget();
				const meet = s.meet.bind(s);
				s.meet = (first) => {
					meet(first);
					prepare(into)(s);
				};
				await s.open();
				return s;
			},
			18_000,
		);
		const s = (r as Receiver).s;
		const sends = hit === undefined ? [] : (r?.sends.get(hit) ?? []);
		report({
			case: `${near ? "numbers pass 2^32" : "far from 2^32"}, ${lose === "none" ? "nothing lost" : `one segment shortly ${lose} ${near ? "it" : "a like place"} lost`}, run ${run}`,
			"first number to 2^32, bytes": near ? TOP - s.peerFirst : null,
			...found,
			...(hit === undefined ? {} : { "the lost one, sent times": sends.length, "of these lost": lostSends, "ms between": gaps(sends) }),
			...looked,
			"bytes taken": past(s.expected, s.peerFirst),
			...result,
			"reset came": s.of(RESET).length > 0,
		});
	};
	for (const lose of ["none", "before", "after"] as const)
		for (const near of [true, false]) await one(lose, near, runNumber);
}
/** `bun r6b.ts <part> 2` is a second run, with files of its own. */
const runNumber = Number(process.argv[3] ?? 1);

async function wrapIn(report: Report) {
	for (const order of ["in order", "each pair of segments swapped"])
		for (const before of [500, 1500]) {
			let s: Stream | undefined;
			const result = await overSsh(
				lines(200),
				async (into) => {
					const x = toTarget(TOP - before);
					keep(x, `${order}, ${before} bytes before 2^32`);
					s = x;
					x.onData = into;
					const write = (data: Buffer) => {
						const parts: Array<[number, Buffer]> = [];
						for (let i = 0; i < data.length; i += 100) {
							const part = data.subarray(i, i + 100);
							parts.push([x.next, part]);
							x.next = (x.next + part.length) >>> 0;
						}
						if (order !== "in order")
							for (let i = 0; i + 1 < parts.length; i += 2)
								parts.splice(i, 2, parts[i + 1] as [number, Buffer], parts[i] as [number, Buffer]);
						for (const [seq, part] of parts) x.send(DATA, seq, undefined, part);
					};
					x.write = write;
					await x.open();
					return x;
				},
				10_000,
			);
			const acks = (s as Stream).of(ACK);
			const ranges = acks.flatMap((k) =>
				Array.from({ length: k.data.length / 8 }, (_, i) => [
					k.ack,
					k.data.readUInt32BE(i * 8),
					k.data.readUInt32BE(i * 8 + 4),
				]),
			);
			const high = (n: number | undefined) => (n ?? 0) > TOP / 2;
			report({
				case: `our data ${order}, our first number ${before} before 2^32`,
				"bytes of ours that it acknowledged": past(acks.at(-1)?.ack ?? 0, (s as Stream).first),
				"bytes we sent": past((s as Stream).next, (s as Stream).first),
				"ranges in its acks": ranges.length,
				"of these, acknowledged number before 2^32 and the range after": ranges.filter(
					([k, from]) => high(k) && !high(from),
				).length,
				"of these, from before 2^32 to after": ranges.filter(([, from, to]) => high(from) && !high(to)).length,
				...result,
			});
		}
}

// ── routers alone ───────────────────────────────────────────────────────
async function lossLink(report: Report) {
	await queues();
	await login();
	const once = async (how: string, run: number) => {
		const link = await mustOpen(session, `${how} ${run}`);
		const look = lostOnLink();
		const ok = await flood(link, REQUESTS);
		await quiet(1000);
		report({ case: `${REQUESTS} requests, ${how}, run ${run}`, replies: ok, ...look() });
	};
	for (const run of [1, 2]) await once("the bare link", run);
	const w = await startWire();
	try {
		for (const run of [1, 2]) await once("with wire.py in it", run);
	} finally {
		await w.close();
	}
}
async function hops(report: Report) {
	await queues();
	await login();
	// A stream that opens before the router knows the way stays at 1300.
	for (const run of [1, 2, 3]) {
		const link = await mustOpen(session, `hops ${run}`);
		const look = longest(ring);
		const ok = await flood(link, REQUESTS);
		await quiet(1000);
		report({ case: `${REQUESTS} requests, run ${run}`, "replies": ok, ...look() });
	}
}

// ── runner ──────────────────────────────────────────────────────────────
interface PartOf {
	body: (r: Report) => Promise<void>;
	/** Without nodes of ours; `wire` still puts wire.py into the link. */
	node?: false;
	wire?: true;
	file?: string;
	queues?: true;
}
const PARTS: Record<string, PartOf> = {
	loss: { body: loss, queues: true },
	gap: { body: gap },
	open: { body: openPart },
	"open-resend": { body: openResend },
	"open-arrive": { body: openArrive },
	"open-close": { body: openClose },
	"open-window": { body: openWindow, queues: true },
	wrap: { body: wrap, queues: true, file: `wrap-${runNumber}` },
	"wrap-in": { body: wrapIn },
	"loss-link": { body: lossLink, queues: true, node: false },
	hops: { body: hops, queues: true, node: false, ...(ring ? {} : { wire: true }), file: ring ? "hops-two" : "hops-one" },
	unread: {
		body: async (report) => {
			await queues();
			await unread(report);
		},
		queues: true,
		node: false,
		wire: true,
	},
};
const part = PARTS[process.argv[2] ?? ""];
if (!part) throw new Error(`usage: r6b.ts ${Object.keys(PARTS).join(" | ")}`);
const name = part.file ?? `${process.argv[2]}${runNumber > 1 ? `-${runNumber}` : ""}`;

const romon = async (m: typeof agent): Promise<Json> => {
	const r = (await m.rest.rest("GET", "/tool/romon")) as Json;
	return {
		enabled: r["enabled"],
		"without secrets": !r["secrets"],
		"links disabled": (await m.rows("/interface"))
			.filter((i) => /^ether[23]$/.test(i["name"] ?? ""))
			.map((i) => `${i["name"]} ${i["disabled"]}`)
			.sort(),
		queues: (await m.rows("/queue/interface"))
			.filter((i) => /^ether[23]$/.test(i["interface"] ?? ""))
			.map((i) => i["queue"]),
		ports: (await m.rows("/tool/romon/port")).map((p) => ({
			interface: p["interface"],
			default: p["default"],
			disabled: p["disabled"],
			forbid: p["forbid"],
			cost: p["cost"],
			"without secrets": !p["secrets"],
		})),
	};
};
/** As lab-setup.ts leaves them. */
const linksOf = (who: string) =>
	ring ? ["ether2 false", `ether3 ${who === "agent"}`] : ["ether2 false"];
const transcripts = join(LAB_DIR, "transcripts/r6b");
mkdirSync(transcripts, { recursive: true });
if (part.node !== false) await start();
else if (part.wire) await startWire();
try {
	await runPart({
		dir: import.meta.dir,
		leg: "r6b",
		name,
		transcripts,
		commands: part.queues ? [
					`${QUEUE} numbers=ether2 queue=${SOFTWARE}`,
					`${TYPE}/add name=${LONG} kind=pfifo pfifo-limit=2000`,
				] : [],
		snapshot: async () =>
			Object.fromEntries(
				await Promise.all(
					Object.entries(routers).map(async ([who, m]) => [who, await romon(m)]),
				),
			) as Json,
		ready: (before) =>
			Object.entries(before).every(([who, r]) =>
				Bun.deepEquals(r, {
					enabled: "true",
					"without secrets": true,
					"links disabled": linksOf(who),
					queues: linksOf(who).map(() => HARDWARE),
					ports: [
						{
							interface: "all",
							default: "true",
							disabled: "false",
							forbid: "false",
							cost: "100",
							"without secrets": true,
						},
					],
				}),
			),
		body: part.body,
	});
	const kept = part.node === false ? [] : keptFrames();
	if (kept.length > 0)
		writeFileSync(
			join(import.meta.dir, `step-r6b-${name}.jsonl`),
			kept.map((r) => `${JSON.stringify(r)}\n`).join(""),
		);
} finally {
	if (part.node !== false || part.wire) await wire.close();
}
process.exit(0);
