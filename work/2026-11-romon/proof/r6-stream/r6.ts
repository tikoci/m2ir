// cspell:ignore acking ASKPASS srtt seqerr ROSSSH
/**
 * R6: the stream engine of 7.25.3, asked by a RoMON node of our own on the
 * link (leg-r6.yaml has what we expected). The target is the router asked.
 *
 *   bun r6.ts setup | resend | arrive | close | size | window | fast | seqerr | pieces | refresh
 *
 * Writes control-<part>.json, and step-r6-<part>.jsonl with the frames of some
 * of its streams. Times are those at which a frame left the target.
 */
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { seal } from "../../harness/auth.ts";
import { LAB_DIR, labSecret } from "../../harness/lab-secrets.ts";
import { agent, change, type Json, runPart, target } from "../../harness/leg.ts";
import { Node, SEGMENT, type Segment, Stream } from "../../harness/node.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import { Wire } from "../../harness/wire.ts";

const { CONNECT, ACCEPT, DATA, ACK, CLOSE, RESET } = SEGMENT;
const [PING, SSH] = [1, 3];
const BANNER = Buffer.from("SSH-2.0-m2ir\r\n");
const NAMES = ["connect", "accept", "data", "ack", "close", "reset"];
const nameOf = (s: Segment) => NAMES[s.type] ?? `type ${s.type}`;
const gaps = (all: Segment[]) =>
	all.slice(1).map((s, i) => Math.round(s.ms - (all[i]?.ms ?? 0)));
const quiet = (ms: number) => Bun.sleep(ms);

let node: Node;
const streams = new Map<number, Stream>();
/** Segments for a port that no stream of ours has. */
const strays: Segment[] = [];
function stream(): Stream {
	const s = new Stream(node, SSH);
	streams.set(s.port, s);
	return s;
}
async function opened(): Promise<Stream> {
	const s = stream();
	await s.open();
	return s;
}
/** The answers to one thing we do, in order, without the keepalive. */
async function answers(s: Stream, act: () => void, ms = 300): Promise<Segment[]> {
	const n = s.got.length;
	act();
	await quiet(ms);
	return s.got.slice(n);
}
const named = (all: Segment[]) => all.map(nameOf);
/** Is the stream still there? An unknown one gets a reset for an ack. */
const alive = async (s: Stream) =>
	!named(await answers(s, () => s.ack())).includes("reset");

// ── frames for the repo ─────────────────────────────────────────────────
const scenes = new Map<number, string>();
const keep = (s: Stream, scene: string) => scenes.set(s.port, scene);
/**
 * The whole frames of the kept streams. The bytes of a data segment are written
 * as 00 after the second one; the ranges of an ack stay.
 */
function keptFrames(): Json[] {
	const first = new Map<string, number>();
	/** The scene of a datagram in pieces, by its id: only its start has ports. */
	const inPieces = new Map<number, string | undefined>();
	return node.log.flatMap(({ at, own, frame }) => {
		if (frame[14] !== 3) return [];
		const [id, word] = [frame.readUInt16BE(56), frame.readUInt16BE(58)];
		const later = (word & 0xfff8) !== 0;
		const scene = later
			? inPieces.get(id)
			: scenes.get(frame.readUInt16BE(own ? 70 : 72));
		if (!later && (word & 1) !== 0) inPieces.set(id, scene);
		if (!scene) return [];
		const b = Buffer.from(frame);
		if (later) b.fill(0, 70);
		else if (b[74] === DATA) b.fill(0, 86);
		const t0 = first.get(scene) ?? at;
		first.set(scene, t0);
		return [
			{
				scene,
				from: own ? "node" : "target",
				tMs: Math.round((at - t0) * 10) / 10,
				frameHex: b.toString("hex"),
			},
		];
	});
}

// ── parts ───────────────────────────────────────────────────────────────
type Report = (row: Json) => void;

async function setup(report: Report) {
	const at = (a: Segment, s: Stream) => ({
		"its numbers are ours": a.ack === s.first,
	});
	const waiting = stream();
	const wrong = stream();
	const twice = stream();
	keep(waiting, "an accept that is not acknowledged");
	await waiting.open(false);
	await wrong.open(false);
	await twice.open(false);
	twice.send(CONNECT, twice.first, 0);
	twice.send(CONNECT, (twice.first + 5) >>> 0, 0);
	wrong.send(ACK, wrong.first, wrong.peerFirst + 1);
	wrong.send(ACK, wrong.first + 1, wrong.peerFirst);
	await quiet(6500);
	report({
		case: "the accept is not acknowledged",
		accepts: waiting.of(ACCEPT).length,
		"ms between them": gaps(waiting.of(ACCEPT)),
		...at(waiting.of(ACCEPT)[0] as Segment, waiting),
		"then sent": named(waiting.got.filter((s) => s.type !== ACCEPT)),
		"an ack after that gets": named(
			await answers(waiting, () => waiting.send(ACK, waiting.first, waiting.peerFirst)),
		),
	});
	report({
		case: "an ack with a number that is 1 too high, each of the two",
		accepts: wrong.of(ACCEPT).length,
		"data came": wrong.of(DATA).length,
	});
	report({
		case: "the same connect again, and one with another number",
		"ms between accepts": gaps(twice.of(ACCEPT)),
		"all accepts the same": twice
			.of(ACCEPT)
			.every((s) => s.seq === twice.peerFirst && s.ack === twice.first),
	});
	for (const type of [ACCEPT, DATA, ACK, CLOSE, RESET]) {
		const s = stream();
		const got = await answers(s, () =>
			s.send(type, 111, 222, type === DATA ? BANNER : undefined),
		);
		report({
			case: `${NAMES[type]} for a stream that does not exist`,
			answers: named(got),
			"with the numbers as sent": got.every((a) => a.seq === 111 && a.ack === 222),
		});
	}
	const s = await opened();
	await quiet(200);
	report({
		case: "on an open stream, our first connect again",
		answers: named(await answers(s, () => s.send(CONNECT, s.first, 0))),
		"still there": await alive(s),
	});
}

/** The gaps the code makes from a smoothed round trip, in ms times 1024. */
const waits = (srtt: number, n = 10) =>
	Array.from({ length: n }, (_, i) =>
		10 * Math.min(100, Math.floor((Math.floor(((srtt + (srtt >> 1)) * 2 ** i + 1023) / 1024) + 9) / 10) + 1),
	);
const START = 10 * 1024;
const after = (srtt: number, ms: number) => srtt + ms * 64 - (srtt >> 4);

async function resend(report: Report) {
	// Two segments come one after the other: the SSH greeting at the open, and
	// the key exchange as the answer to our greeting. The first is acknowledged
	// after `hold` ms, the second never.
	const one = async (hold: number | null) => {
		const s = stream();
		s.acking = false;
		if (hold === null) keep(s, "data that is never acknowledged");
		if (hold === 300) keep(s, "the first data acknowledged after 300 ms");
		await s.open();
		await s.until((x) => x.of(DATA).length > 0, 2000);
		const greeting = s.of(DATA)[0] as Segment;
		if (hold !== null) {
			await quiet(hold);
			s.ack();
			await quiet(50);
			s.write(BANNER);
			await s.until((x) => x.of(DATA).some((d) => d.seq !== greeting.seq), 2000);
		}
		const first =
			hold === null ? greeting : s.of(DATA).find((d) => d.seq !== greeting.seq);
		await quiet(10_500);
		const same = s.of(DATA).filter((d) => d.seq === first?.seq);
		const srtt = hold === null ? START : after(START, hold);
		const [seen, expected] = [gaps(same), waits(srtt)];
		report({
			case:
				hold === null
					? "no segment is ever acknowledged"
					: `the first segment is acknowledged after ${hold} ms, the next never`,
			"sent, times": same.length,
			"ms between": seen,
			"by the formula": expected,
			"largest difference, ms": Math.max(
				...expected.map((e, i) => Math.abs(e - (seen[i] ?? 0))),
			),
			"data the same each time": same.every((d) => d.data.equals(same[0]?.data ?? d.data)),
			"close or reset came": s.of(CLOSE, RESET).length,
			"an ack 10.5 s after the first gets": named(await answers(s, () => s.ack())),
		});
	};
	await Promise.all([null, 1, 100, 300, 1000, 3000].map(one));
}

async function arrive(report: Report) {
	const ranges = (s: Segment | undefined) =>
		Array.from({ length: (s?.data.length ?? 0) / 8 }, (_, i) => [
			s?.data.readUInt32BE(i * 8) ?? 0,
			s?.data.readUInt32BE(i * 8 + 4) ?? 0,
		]);
	const at = (s: Stream, x: number) => (x - s.next) >>> 0;
	const put = (s: Stream, offset: number, n: number) =>
		answers(s, () => s.send(DATA, s.next + offset, s.expected, Buffer.alloc(n, 0x41)), 150);
	const show = (s: Stream, got: Segment[]) => {
		const acks = got.filter((a) => a.type === ACK);
		return {
			acks: acks.length,
			"next byte moved by": acks.at(-1) ? at(s, acks.at(-1)?.ack ?? 0) : null,
			ranges: ranges(acks.at(-1)).map((r) => r.map((x) => at(s, x))),
		};
	};
	for (const offset of [69_631, 69_632, 69_633, 80_000]) {
		const s = await opened();
		keep(s, `data ${offset} past the next byte`);
		await quiet(100);
		report({ case: `8 bytes, ${offset} past the next byte`, ...show(s, await put(s, offset, 8)) });
	}
	const s = await opened();
	keep(s, "runs of data that are not in order");
	await quiet(100);
	for (let i = 10; i >= 1; i--) {
		const got = await put(s, i * 100, 10);
		if (i < 3) report({ case: `run ${11 - i} of 10, from the far end on`, ...show(s, got) });
	}
	report({ case: "one of them again", ...show(s, await put(s, 100, 10)) });
	report({ case: "one that overlaps another by 5", ...show(s, await put(s, 105, 10)) });
	report({ case: "one that joins two runs", ...show(s, await put(s, 110, 90)) });
	report({ case: "no data, far past", ...show(s, await put(s, 5000, 0)) });
	const five = await answers(s, () => {
		for (let i = 0; i < 5; i++)
			s.send(DATA, s.next + 2000 + i * 10, s.expected, Buffer.alloc(10, 0x41));
	});
	report({ case: "five at once", ...show(s, five) });
	// In order: the greeting, then the same bytes again.
	const t = await opened();
	keep(t, "data that was taken, again");
	await quiet(100);
	const start = t.next;
	t.write(BANNER);
	await quiet(200);
	t.next = start;
	report({ case: "bytes that were taken, again", ...show(t, await put(t, 0, BANNER.length)) });
	report({ case: "the same, and 4 new bytes after them", ...show(t, await put(t, 0, BANNER.length + 4)) });
}

async function close(report: Report) {
	const a = await opened();
	keep(a, "we close, again and again");
	await quiet(200);
	const first = await answers(a, () => a.close(), 200);
	const rest: string[][] = [];
	for (let i = 0; i < 7; i++) rest.push(named(await answers(a, () => a.close(), 600)));
	report({
		case: "we close, then again each 0.6 s",
		answers: named(first),
		"its numbers are the first ones": first.every(
			(s) => s.seq === a.peerFirst && s.ack === a.first,
		),
		"to the others": rest.map((r) => r.join(" ") || "nothing"),
	});
	const wrong = await opened();
	await quiet(200);
	report({
		case: "a close with another number",
		answers: [
			named(await answers(wrong, () => wrong.send(CLOSE, wrong.first + 1, wrong.peerFirst))),
			named(await answers(wrong, () => wrong.send(CLOSE, wrong.first, wrong.peerFirst + 1))),
		],
		"still there": await alive(wrong),
	});
	const reset = await opened();
	keep(reset, "a reset with numbers that fit nothing");
	await quiet(200);
	report({
		case: "a reset with numbers that fit nothing",
		answers: named(await answers(reset, () => reset.send(RESET, 111, 222))),
		"still there": await alive(reset),
	});
	// Not SSH: the service ends the stream.
	const bad = Buffer.from("this is not ssh\r\n".repeat(20));
	const theirs = await opened();
	keep(theirs, "the target closes and gets no answer");
	await quiet(200);
	theirs.write(bad);
	const unread = stream();
	unread.acking = false;
	keep(unread, "the target has data that is never acknowledged, and its service ends");
	await unread.open();
	await quiet(200);
	// A data segment carries an ack too: this one names their first byte.
	unread.send(DATA, unread.next, unread.peerFirst, bad);
	await quiet(9000);
	const closes = theirs.of(CLOSE);
	report({
		case: "the target closes and we do not answer",
		closes: closes.length,
		"ms between": gaps(closes),
		"its numbers are the first ones": closes.every(
			(s) => s.seq === theirs.peerFirst && s.ack === theirs.first,
		),
		"an ack after that gets": named(await answers(theirs, () => theirs.ack())),
	});
	report({
		case: "the same with its data never acknowledged",
		"data sent, times": unread.of(DATA).length,
		closes: unread.of(CLOSE).length,
		"an ack after that gets": named(await answers(unread, () => unread.ack())),
	});
}

async function seqerr(report: Report) {
	const secret = randomBytes(12).toString("hex");
	await change(target, "/tool/romon/set", { secrets: secret }, { secrets: "" });
	const frame = node.dataFrame(Node.ports(40_000, PING, Buffer.alloc(8)));
	const good = seal(frame, 1000n, secret);
	node.frame(good);
	await quiet(300);
	const n = node.frames.length;
	const t0 = performance.now();
	for (let i = 0; i < 40; i++) {
		node.frame(good);
		await quiet(i * 200 + 200 - (performance.now() - t0));
	}
	const errors = node.frames.slice(n).filter((f) => f.frame[14] === 4);
	report({
		case: "one frame 40 times again, 200 ms apart",
		"sequence-errors": errors.length,
		"ms between": errors.slice(1).map((e, i) => Math.round(e.ms - (errors[i]?.ms ?? 0))),
		"all name": [...new Set(errors.map((e) => `${e.frame.readBigUInt64BE(42)}`))],
	});
}

async function pieces(report: Report) {
	let port = 41_000;
	const echo = async (act: (port: number) => Promise<void> | void, ms = 400) => {
		const from = ++port;
		await act(from);
		const end = performance.now() + ms;
		while (performance.now() < end && !node.datagrams.some((d) => d.to === from))
			await quiet(5);
		return node.datagrams.filter((d) => d.to === from).map((d) => d.payload.length + 4);
	};
	const send = (data: Buffer, at: number, last: boolean, id: number) =>
		node.frame(node.dataFrame(data, at | 1 | (last ? 2 : 0), id));
	let id = 100;
	for (const [count, size] of [[1023, 8], [1024, 8], [1025, 8]] as const)
		report({
			case: `a datagram in ${count} pieces of ${size} bytes`,
			"echoed, bytes": await echo((from) => {
				const whole = Node.ports(from, PING, Buffer.alloc(count * size - 4));
				const own = id++;
				for (let i = 0; i < count; i++)
					send(whole.subarray(i * size, (i + 1) * size), i * size, i === count - 1, own);
			}, 1500),
		});
	for (const size of [8, 12, 16])
		report({
			case: `two pieces, the first of ${size} bytes`,
			"echoed, bytes": await echo((from) => {
				const whole = Node.ports(from, PING, Buffer.alloc(40));
				const own = id++;
				send(whole.subarray(0, size), 0, false, own);
				send(whole.subarray(size), size, true, own);
			}),
		});
	// The first is left unfinished, then n more; can it still be finished?
	for (const n of [255, 256, 257, 258])
		report({
			case: `a datagram finished after ${n} newer ones were left unfinished`,
			"echoed, bytes": await echo(async (from) => {
				const whole = Node.ports(from, PING, Buffer.alloc(40));
				const own = id++;
				// Push out what earlier cases left.
				send(whole.subarray(0, 16), 0, false, own);
				for (let i = 0; i < n; i++)
					send(Node.ports(1, 2, Buffer.alloc(12)), 0, false, id++);
				await quiet(300);
				send(whole.subarray(16), 16, true, own);
			}),
		});
}

async function refresh(report: Report) {
	// The SSH service ends a stream without a login, so each that ends is
	// answered and replaced: there are always n.
	const count = async (n: number) => {
		const t0 = performance.now();
		const ended: number[] = [];
		const open = new Set<Stream>();
		let over = false;
		const one = async () => {
			const s = stream();
			open.add(s);
			s.onEnd = (by) => {
				open.delete(s);
				if (by === "close") s.close();
				ended.push(Math.round((performance.now() - t0) / 1000));
				if (!over) one();
			};
			await s.open();
		};
		for (let i = 0; i < n; i++) await one();
		const from = node.floods.length;
		const least = { open: n };
		while (performance.now() - t0 < 47_000) {
			await quiet(4000);
			least.open = Math.min(least.open, open.size);
			for (const s of open) s.ack();
		}
		const at = node.floods.slice(from);
		report({
			case: `${n} open for 47 s`,
			"least open at a look each 4 s": least.open,
			"s at which one ended and was replaced": ended.slice(),
			"ms between the target's multicast requests": at
				.slice(1)
				.map((t, k) => Math.round(t - (at[k] ?? 0))),
		});
		over = true;
		for (const s of open) s.close();
		await quiet(4000);
	};
	await count(1);
	await count(10);
}

// ── a stream under a real SSH client ────────────────────────────────────
/**
 * What `command` prints on the target over a stream of ours: OpenSSH speaks to
 * a local port, and each connection to it becomes a stream.
 */
async function overSsh(command: string, use: (s: Stream) => void, maxMs: number) {
	const made = Promise.withResolvers<Stream>();
	let mine: Stream | undefined;
	const early: Buffer[] = [];
	const server = Bun.listen({
		hostname: "127.0.0.1",
		port: 0,
		socket: {
			async open(socket) {
				const s = stream();
				let waiting: Buffer[] = [];
				s.onData = (d) => {
					waiting.push(Buffer.from(d));
					drain();
				};
				const drain = () => {
					const all = Buffer.concat(waiting);
					const n = socket.write(all);
					waiting = n < all.length ? [all.subarray(Math.max(n, 0))] : [];
				};
				drains.set(socket, drain);
				s.onEnd = () => socket.end();
				try {
					await s.open();
				} catch (e) {
					made.reject(e);
					return;
				}
				mine = s;
				for (const d of early.splice(0)) s.write(d);
				made.resolve(s);
			},
			data(_, d) {
				if (mine) mine.write(Buffer.from(d));
				else early.push(Buffer.from(d));
			},
			drain(socket) {
				drains.get(socket)?.();
			},
			close() {
				mine?.close();
			},
		},
	});
	const drains = new Map<unknown, () => void>();
	const options = [
		"PubkeyAuthentication=no",
		"NumberOfPasswordPrompts=1",
		"StrictHostKeyChecking=no",
		"UserKnownHostsFile=/dev/null",
		"LogLevel=ERROR",
	];
	const p = Bun.spawn(
		[
			...["ssh", "-T", "-F", "/dev/null", "-p", String(server.port)],
			...options.flatMap((o) => ["-o", o]),
			"lab-target@127.0.0.1",
			command,
		],
		{
			env: {
				...process.env,
				SSH_ASKPASS: join(import.meta.dir, "../s1-ssh/ask.sh"),
				SSH_ASKPASS_REQUIRE: "force",
				LAB_ASK: labSecret("lab-target"),
			},
			stdin: "ignore",
			stdout: "pipe",
			stderr: "pipe",
			timeout: maxMs,
		},
	);
	const output = Promise.all([
		new Response(p.stdout).text(),
		new Response(p.stderr).text(),
		p.exited,
	]);
	// ssh can end, by itself or by its timeout, before it has a stream.
	const ended = output.then(([, err, code]): never => {
		throw new Error(`ssh ended with ${code}: ${err.trim()}`);
	});
	let s: Stream;
	let text: string;
	let err: string;
	try {
		s = await Promise.race([made.promise, ended]);
		use(s);
		[text, err] = await output;
	} finally {
		p.kill();
		server.stop(true);
	}
	const got = text.split("\n").filter((l) => l.trim()).length;
	return { s, lines: err ? `${got}, ssh: ${err.trim().split("\n")[0]}` : got };
}
/** Prints n lines of 72 characters. */
const lines = (n: number) =>
	`:local x "0123456789012345678901234567890123456789012345678901234567890123456789"; :for i from=1 to=${n} do={:put $x}`;

/**
 * Hold the acks back for 1 s once the output runs. Only what waits behind a
 * full send limit is joined to the longest segments.
 */
function pause(s: Stream): void {
	const timer = setInterval(() => {
		if (s.expected - s.peerFirst < 10_000) return;
		clearInterval(timer);
		s.acking = false;
		setTimeout(() => {
			s.acking = true;
			s.ack();
		}, 1000);
	}, 1);
}

/** Keep only the frames of one segment of full length. */
function longSegment(s: Stream, mtu: number): void {
	const at = node.log.findIndex(
		({ own, frame }) =>
			!own &&
			frame[14] === 3 &&
			(frame.readUInt16BE(58) & 0xfff9) === 1 &&
			frame.readUInt16BE(72) === s.port &&
			s.got.some((d) => d.data.length === 1300 && d.seq === frame.readUInt32BE(76)),
	);
	const id = node.log[at]?.frame.readUInt16BE(56);
	const all = node.log
		.slice(at)
		.filter(({ own, frame }) => !own && frame[14] === 3 && frame.readUInt16BE(56) === id)
		.slice(0, mtu === 600 ? 3 : 2);
	long.push(
		...all.map(({ frame }) => {
			const b = Buffer.from(frame);
			b.fill(0, (b.readUInt16BE(58) & 0xfff8) === 0 ? 86 : 70);
			return {
				scene: `a segment of 1300 bytes, MTU ${mtu}`,
				from: "target",
				frameHex: b.toString("hex"),
			};
		}),
	);
}
const long: Json[] = [];

async function size(report: Report) {
	for (const mtu of [1500, 1400, 1371, 1370, 1369, 600]) {
		node.mtu = mtu;
		const ask = async () =>
			(await target.rest.rest("POST", "/tool/romon/discover", {
				duration: "2s",
			})) as Array<Record<string, string>>;
		// The first one still tells the MTU of the time before.
		await ask();
		const seen = (await ask()).filter((r) => r["address"]?.replaceAll(":", "").toLowerCase() === node.id.toString("hex"));
		const from = node.frames.length;
		const { s, lines: got } = await overSsh(lines(1500), pause, 15_000);
		const data = s.of(DATA);
		const longest = Math.max(...data.map((d) => d.data.length));
		if (mtu === 1369 || mtu === 600) longSegment(s, mtu);
		report({
			case: `MTU ${mtu} in our route entry`,
			"l2mtu in the target's discover": seen.at(-1)?.["l2mtu"],
			"longest segment": longest,
			"frames it came in": data.find((d) => d.data.length === longest)?.frames,
			"longest frame": Math.max(...node.frames.slice(from).map((f) => f.frame.length)),
			"lines received": got,
		});
	}
}

async function window(report: Report) {
	const plain = await overSsh(lines(1500), () => {}, 15_000);
	const first = new Set(plain.s.of(DATA).map((d) => d.seq));
	report({
		case: "every segment acknowledged at once",
		"segments, and sent again": [first.size, plain.s.of(DATA).length - first.size],
		"lines received": plain.lines,
	});

	const hold = async (name: string, ranges: boolean) => {
		let [held, top, count, began] = [0, 0, 0, 0];
		const { s, lines: got } = await overSsh(
			lines(1500),
			(x) => {
				const take = x.take.bind(x);
				x.take = (segment) => {
					// Once the output runs, 1.5 s without an acknowledged byte more.
					if (!began && segment.type === DATA && x.expected - x.peerFirst > 20_000) {
						began = performance.now();
						held = x.expected;
						x.acking = false;
					}
					const holding = began > 0 && performance.now() - began < 1500;
					take(segment);
					if (!began || segment.type !== DATA) return;
					if (holding) {
						count++;
						top = Math.max(top, (segment.seq + segment.data.length - held) >>> 0);
						if (ranges) {
							const r = Buffer.alloc(8);
							r.writeUInt32BE(held, 0);
							r.writeUInt32BE(x.expected, 4);
							x.send(ACK, 0, held, r);
						}
					} else if (!x.acking) {
						x.acking = true;
						x.ack();
					}
				};
			},
			20_000,
		);
		report({
			case: name,
			"bytes past the acknowledged one": top,
			"segments in that time, sent again or not": count,
			"lines received": got,
			"ended by": named(s.of(CLOSE, RESET)).at(-1) ?? "us",
		});
	};
	await hold("1.5 s without an ack", false);
	const from = node.frames.length;
	const mark = pcapEnd(readFileSync(target.pcap));
	await hold("1.5 s with acks that stand still and name the rest in a range", true);
	await quiet(1000);
	const toNode = framesFrom(readFileSync(target.pcap), mark).filter((f) =>
		Buffer.from(f.bytes).subarray(0, 6).equals(node.id),
	);
	const got = new Map<string, number>();
	for (const { frame } of node.frames.slice(from)) {
		const key = frame.toString("hex");
		got.set(key, (got.get(key) ?? 0) + 1);
	}
	const missing = toNode.filter((f) => {
		const key = Buffer.from(f.bytes).toString("hex");
		const left = got.get(key) ?? 0;
		got.set(key, left - 1);
		return left <= 0;
	});
	report({
		case: "the same run, at both ends of the wire",
		"frames for the node in the target's capture": toNode.length,
		"of these, the node did not get": missing.length,
	});
}

/** How soon a stream is given up when its acks came at once before. */
async function fast(report: Report) {
	for (const bytes of [5000, 20_000, 100_000]) {
		let held: Stream | undefined;
		await overSsh(
			lines(1500),
			(x) => {
				held = x;
				const take = x.take.bind(x);
				x.take = (segment) => {
					if (x.acking && x.expected - x.peerFirst > bytes) {
						x.acking = false;
						// Nothing of ours after this, so nothing that acknowledges.
						x.write = () => {};
					}
					take(segment);
				};
			},
			13_000,
		);
		const s = held as Stream;
		const sends = Map.groupBy(s.of(DATA), (d) => d.seq);
		const most = [...sends.values()].reduce((a, b) => (b.length > a.length ? b : a));
		report({
			case: `no ack more after ${bytes} bytes that were acknowledged at once`,
			"most sends of one segment": most.length,
			"ms between": gaps(most),
			"ms from the first to the last": Math.round((most.at(-1)?.ms ?? 0) - (most[0]?.ms ?? 0)),
			"an ack after that gets": named(await answers(s, () => s.ack())),
		});
	}
}

// ── runner ──────────────────────────────────────────────────────────────
const PARTS: Record<string, { body: (r: Report) => Promise<void>; commands?: string[] }> = {
	setup: { body: setup },
	resend: { body: resend },
	arrive: { body: arrive },
	close: { body: close },
	size: { body: size },
	window: { body: window },
	fast: { body: fast },
	pieces: { body: pieces },
	refresh: { body: refresh },
	seqerr: { body: seqerr, commands: ["/tool/romon/set secrets=PLACEHOLDER"] },
};
const name = process.argv[2] ?? "";
const part = PARTS[name];
if (!part) throw new Error(`usage: r6.ts ${Object.keys(PARTS).join(" | ")}`);

const romon = async (m: typeof agent): Promise<Json> => {
	const r = (await m.rest.rest("GET", "/tool/romon")) as Json;
	return {
		enabled: r["enabled"],
		"without secrets": !r["secrets"],
		"link port disabled": (await m.rows("/interface")).find(
			(i) => i["name"] === "ether2",
		)?.["disabled"],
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
const nic = (await target.rows("/interface")).find((i) => i["name"] === "ether2")?.[
	"mac-address"
];
const transcripts = join(LAB_DIR, "transcripts/r6");
mkdirSync(transcripts, { recursive: true });
const wire = new Wire(agent, target);
await wire.ready;
node = new Node(wire, Buffer.from((nic ?? "").replaceAll(":", ""), "hex"));
node.onSegment = (s) => {
	const own = streams.get(s.to);
	if (own) own.take(s);
	else strays.push(s);
};
try {
	await runPart({
		dir: import.meta.dir,
		leg: "r6",
		name,
		transcripts,
		commands: part.commands ?? [],
		snapshot: async () => ({
			"lab-agent": await romon(agent),
			"lab-target": await romon(target),
		}),
		ready: (before) =>
			Object.values(before).every((r) =>
				Bun.deepEquals(r, {
					enabled: "true",
					"without secrets": true,
					"link port disabled": "false",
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
	const kept = [...keptFrames(), ...long];
	if (kept.length > 0)
		writeFileSync(
			join(import.meta.dir, `step-r6-${name}.jsonl`),
			kept.map((r) => `${JSON.stringify(r)}\n`).join(""),
		);
} finally {
	await wire.close();
}
process.exit(0);
