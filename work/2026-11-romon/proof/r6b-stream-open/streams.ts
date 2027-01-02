// cspell:ignore acking ASKPASS seg
/**
 * What the parts of r6b.ts share: a wire with a node at each end, a receiver
 * that keeps and names data like a router, a sender that sends again, streams
 * the agent opens to us, a stream whose numbers lie where we want them, and SSH
 * over a stream.
 *
 * Node `b` speaks to the target and opens streams, as in R6. Node `a` speaks to
 * the agent and is opened to, by a connect of the WinBox relay.
 */
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { labSecret } from "../../harness/lab-secrets.ts";
import { agent, type Json, type Machine, target } from "../../harness/leg.ts";
import { Node, SEGMENT, type Segment, Stream } from "../../harness/node.ts";
import { Wire } from "../../harness/wire.ts";

export const { CONNECT, ACCEPT, DATA, ACK, CLOSE, RESET } = SEGMENT;
export const [SSH, WINBOX] = [3, 4];
export const TOP = 2 ** 32;
const NAMES = ["connect", "accept", "data", "ack", "close", "reset"];
export const nameOf = (s: Segment) => NAMES[s.type] ?? `type ${s.type}`;
export const named = (all: Segment[]) => all.map(nameOf);
export const gaps = (all: Segment[]) =>
	all.slice(1).map((s, i) => Math.round(s.ms - (all[i]?.ms ?? 0)));
export const quiet = (ms: number) => Bun.sleep(ms);
/** How far `x` is past `from`, also across 2^32. */
export const past = (x: number, from: number) => (x - from) | 0;

// ── the two nodes ───────────────────────────────────────────────────────
const macOf = async (m: Machine) =>
	Buffer.from(
		((await m.rows("/interface")).find((i) => i["name"] === "ether2")?.[
			"mac-address"
		] ?? "").replaceAll(":", ""),
		"hex",
	);
export let wire: Wire;
export let [a, b]: [Node, Node] = [] as unknown as [Node, Node];
const streams = new Map<string, Stream>();
const keyOf = (n: Node, own: number, peer: number) => `${n.end}:${own}:${peer}`;
export const own = (s: Stream): Stream => {
	streams.set(keyOf(s.node, s.port, s.service), s);
	return s;
};
/** A connect of the agent to our port 4, each port of the agent once. */
export let onConnect: (c: Segment) => void = () => {};
export const answerConnects = (f: typeof onConnect) => {
	onConnect = f;
};
/** Segments of the target for a port that has no stream, see `seek`. */
let onStray: (s: Segment) => void = () => {};
const asked = new Set<number>();

/** The wire alone: it passes all frames on, and has room for many more. */
export async function startWire(): Promise<Wire> {
	wire = new Wire(agent, target);
	await wire.ready;
	return wire;
}
export async function start(): Promise<void> {
	await startWire();
	a = new Node(wire, await macOf(agent), "a");
	b = new Node(wire, await macOf(target), "b");
	for (const n of [a, b])
		n.onSegment = (s) => {
			const mine = streams.get(keyOf(n, s.to, s.from));
			if (mine) mine.take(s);
			else if (n === b) onStray(s);
			else if (s.type === CONNECT && !asked.has(s.from)) {
				asked.add(s.from);
				onConnect(s);
			}
		};
}
export const idOf = (n: Node) => n.id.toString("hex").match(/../g)?.join(":") ?? "";

/** Our end of the stream that `c` asks for. */
export const served = (c: Segment) => own(new Stream(a, c.from, WINBOX));
export const toTarget = (first?: number) => own(new Stream(b, SSH, undefined, first));

/** The answers to one thing we do, in order. */
export async function answers(s: Stream, act: () => void, ms = 300): Promise<Segment[]> {
	const n = s.got.length;
	act();
	await quiet(ms);
	return s.got.slice(n);
}
/**
 * The same by name, with the message that a port is gone. The side that opened
 * has a port for each stream, so it says that where the other sends a reset.
 */
export async function replies(s: Stream, act: () => void, ms = 300): Promise<string[]> {
	const n = s.node.datagrams.length;
	const got = (await answers(s, act, ms)).map((x) => ({ ms: x.ms, name: nameOf(x) }));
	const gone = s.node.datagrams
		.slice(n)
		.filter((d) => d.payload.length === 0 && (d.from & 0x7fff) === s.service && d.to === s.port)
		.map((d) => ({ ms: d.ms, name: "port gone" }));
	return [...got, ...gone].sort((x, y) => x.ms - y.ms).map((x) => x.name);
}
/** Is the stream still there? One that is not answers an ack. */
export const alive = async (s: Stream) =>
	!(await replies(s, () => s.ack())).some((x) => x === "reset" || x === "port gone");

// ── frames for the repo ─────────────────────────────────────────────────
interface Kept {
	scene: string;
	/** Which of its frames, when all are too many; asked at the end. */
	want: (type: number, seq: number, ack: number, data: Buffer) => boolean;
}
const scenes = new Map<string, Kept>();
export const keep = (s: Stream, scene: string, want: Kept["want"] = () => true) =>
	scenes.set(keyOf(s.node, s.port, s.service), { scene, want });
/** As in r6.ts: a data segment keeps its first two bytes, an ack its ranges. */
export function keptFrames(): Json[] {
	const first = new Map<string, number>();
	return [a, b].flatMap((n) =>
		n.log.flatMap(({ at, own: mine, frame }) => {
			if (frame[14] !== 3 || (frame.readUInt16BE(58) & 0xfff8) !== 0) return [];
			// A port that is gone is named with the top bit.
			const [from, to] = [frame.readUInt16BE(70) & 0x7fff, frame.readUInt16BE(72)];
			const kept = scenes.get(mine ? keyOf(n, from, to) : keyOf(n, to, from));
			if (!kept) return [];
			const t0 = first.get(kept.scene) ?? at;
			first.set(kept.scene, t0);
			if (
				frame.length >= 84 &&
				!kept.want(frame[74] ?? -1, frame.readUInt32BE(76), frame.readUInt32BE(80), frame.subarray(84))
			)
				return [];
			const copy = Buffer.from(frame);
			if (copy[74] === DATA) copy.fill(0, 86);
			return [
				{
					scene: kept.scene,
					from: mine ? "node" : n === a ? "agent" : "target",
					tMs: Math.round((at - t0) * 10) / 10,
					frameHex: copy.toString("hex"),
				},
			];
		}),
	);
}

// ── a receiver and a sender like a router's ─────────────────────────────
/**
 * Takes data like a router: what comes early is kept and named in the ack, the
 * `max` lowest runs of it. `lose` says that a segment is to count as lost; it is
 * told how often the segment has been sent, this time included.
 */
export class Receiver {
	readonly sends = new Map<number, Segment[]>();
	/** Segments that were lost by `lose` and never taken. */
	readonly lost = new Map<number, Segment>();
	readonly early = new Map<number, Segment>();
	holding = false;
	/** Segments that arrived, each time without being named or acknowledged. */
	readonly unnamed = new Set<number>();

	constructor(
		readonly s: Stream,
		public max = 8,
		public lose: (seg: Segment, sends: number) => boolean = () => false,
	) {
		const rest = s.take.bind(s);
		s.take = (seg) => {
			if (seg.type !== DATA) return rest(seg);
			s.got.push(seg);
			const all = this.sends.get(seg.seq) ?? [];
			all.push(seg);
			this.sends.set(seg.seq, all);
			if (this.lose(seg, all.length)) {
				this.lost.set(seg.seq, seg);
				return;
			}
			this.#take(seg);
			if (!this.holding) this.ack();
		};
	}
	#take(seg: Segment): void {
		this.lost.delete(seg.seq);
		if (past(seg.seq, this.s.expected) >= 0 && seg.data.length > 0)
			this.early.set(seg.seq, seg);
		for (let d = this.early.get(this.s.expected); d; ) {
			this.early.delete(d.seq);
			this.unnamed.delete(d.seq);
			this.s.expected = (this.s.expected + d.data.length) >>> 0;
			this.s.onData(d.data);
			d = this.early.get(this.s.expected);
		}
	}
	/** Take what was lost after all. */
	recover(): void {
		for (const seg of [...this.lost.values()]) this.#take(seg);
		this.ack();
	}
	runs(): Array<[number, number]> {
		const runs: Array<[number, number]> = [];
		const all = [...this.early.values()].sort((x, y) => past(x.seq, y.seq));
		for (const d of all) {
			const [last, end] = [runs.at(-1), (d.seq + d.data.length) >>> 0];
			if (last && last[1] === d.seq) last[1] = end;
			else runs.push([d.seq, end]);
		}
		return runs;
	}
	ack(): void {
		const runs = this.runs().slice(0, this.max);
		const top = runs.at(-1)?.[1];
		for (const seq of this.early.keys())
			if (top === undefined || past(seq, top) >= 0) this.unnamed.add(seq);
			else this.unnamed.delete(seq);
		const data = Buffer.alloc(runs.length * 8);
		runs.forEach(([from, to], i) => {
			data.writeUInt32BE(from, i * 8);
			data.writeUInt32BE(to, i * 8 + 4);
		});
		this.s.ack(data.length > 0 ? data : undefined);
	}
}

/** Makes `s.write` keep to a window and send again what is not acknowledged. */
export function reliable(s: Stream, window = 40_000): void {
	const waiting: Buffer[] = [];
	const sent: Array<{ seq: number; data: Buffer }> = [];
	let moved = performance.now();
	const pump = () => {
		while (waiting[0] && past(s.next, sent[0]?.seq ?? s.next) < window) {
			const data = waiting.shift() as Buffer;
			sent.push({ seq: s.next, data });
			s.send(DATA, s.next, undefined, data);
			s.next = (s.next + data.length) >>> 0;
		}
	};
	const take = s.take.bind(s);
	s.take = (seg) => {
		if (seg.type === DATA || seg.type === ACK)
			while (sent[0] && past(seg.ack, sent[0].seq) >= sent[0].data.length) {
				sent.shift();
				moved = performance.now();
			}
		take(seg);
		pump();
	};
	s.write = (data) => {
		for (let i = 0; i < data.length; i += 1300) waiting.push(data.subarray(i, i + 1300));
		pump();
	};
	setInterval(() => {
		if (!sent[0] || performance.now() - moved < 100) return;
		moved = performance.now();
		s.send(DATA, sent[0].seq, undefined, sent[0].data);
	}, 20).unref();
}

// ── a pipe from the agent to the target ─────────────────────────────────
/** Accept the agent's stream and pass its bytes to port 4 of the target. */
export async function pipe(c: Segment): Promise<{ s: Stream; r: Receiver; far: Stream }> {
	const s = served(c);
	const r = new Receiver(s);
	const far = own(new Stream(b, WINBOX));
	new Receiver(far);
	for (const x of [s, far]) reliable(x);
	const early: Buffer[] = [];
	s.onData = (d) => early.push(d);
	far.onData = (d) => s.write(d);
	s.onEnd = () => far.close();
	far.onEnd = () => s.close();
	s.accept(c);
	await far.open();
	for (const d of early) far.write(d);
	s.onData = (d) => far.write(d);
	return { s, r, far };
}

// ── a stream with a number we want ──────────────────────────────────────
/**
 * Connect until the target's first number is between `low` and `high`, and
 * open that stream. The others get a reset.
 */
export async function seek(
	low: number,
	high: number,
	maxMs: number,
	prepare: (s: Stream) => void,
) {
	const t0 = performance.now();
	const firsts = new Map<number, number>();
	// Below 0x8000: the top bit of a port says that it is gone.
	let [port, tries] = [10_000, 0];
	let found: Stream | undefined;
	const next = () => {
		if (found || performance.now() - t0 > maxMs) return;
		port = port >= 32_000 ? 10_001 : port + 1;
		const first = randomBytes(4).readUInt32BE(0);
		firsts.set(port, first);
		b.segment(port, SSH, CONNECT, first, 0);
	};
	onStray = (s) => {
		const first = firsts.get(s.to);
		if (s.type !== ACCEPT || first === undefined) return;
		firsts.delete(s.to);
		tries++;
		if (!found && s.seq >= low && s.seq < high) {
			found = own(new Stream(b, SSH, s.to, first));
			found.got.push(s);
			found.meet(s.seq);
			prepare(found);
			found.send(ACK, found.first, s.seq);
			return;
		}
		b.segment(s.to, SSH, RESET, 1, 1);
		next();
	};
	for (let i = 0; i < 100; i++) next();
	while (!found && performance.now() - t0 < maxMs) await quiet(5);
	await quiet(100);
	onStray = () => {};
	if (!found) throw new Error(`r6b: no such number in ${tries} tries`);
	return { s: found, tries, ms: Math.round(performance.now() - t0) };
}

// ── SSH over a stream ───────────────────────────────────────────────────
/**
 * What `command` prints on the target. OpenSSH speaks to a local port, and the
 * connection to it becomes the stream `make` gives, with its data to `into`.
 */
export async function overSsh(
	command: string,
	make: (into: (d: Buffer) => void) => Promise<Stream>,
	maxMs: number,
): Promise<{ lines: number; error: string | null }> {
	let mine: Stream | undefined;
	const made = Promise.withResolvers<void>();
	const early: Buffer[] = [];
	const server = Bun.listen({
		hostname: "127.0.0.1",
		port: 0,
		socket: {
			async open(socket) {
				let waiting = Buffer.alloc(0);
				drains.set(socket, () => {
					const n = Math.max(socket.write(waiting), 0);
					waiting = waiting.subarray(n);
				});
				const s = await make((d) => {
					waiting = Buffer.concat([waiting, d]);
					drains.get(socket)?.();
				});
				s.onEnd = () => socket.end();
				mine = s;
				made.resolve();
				for (const d of early.splice(0)) s.write(d);
			},
			data(_, d) {
				if (mine) mine.write(Buffer.from(d));
				else early.push(Buffer.from(d));
			},
			drain: (socket) => drains.get(socket)?.(),
			close: () => mine?.close(),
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
		},
	);
	// From when the stream is there: finding one can take longer.
	let timer: Timer | undefined;
	made.promise.then(() => {
		timer = setTimeout(() => p.kill(), maxMs);
	});
	const limit = setTimeout(() => p.kill(), maxMs + 90_000);
	try {
		const [text, err] = await Promise.all([
			new Response(p.stdout).text(),
			new Response(p.stderr).text(),
			p.exited,
		]);
		return {
			lines: text.split("\n").filter((l) => l.trim()).length,
			error: err.trim().split("\n")[0] || null,
		};
	} finally {
		clearTimeout(timer);
		clearTimeout(limit);
		p.kill();
		server.stop(true);
	}
}
/** Prints n lines of 72 characters. */
export const lines = (n: number) =>
	`:local x "0123456789012345678901234567890123456789012345678901234567890123456789"; :for i from=1 to=${n} do={:put $x}`;
