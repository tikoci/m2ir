/**
 * R4: forwarding, with a router in the middle and two ways to the target.
 *
 *   bun r4.ts hops      discovery and pings over two hops, on both links
 *   bun r4.ts relay     a WinBox link over two hops, and its far link breaks
 *   bun r4.ts secrets   secrets per link, and a middle router without one
 *   bun r4.ts hello     when a port shuts after the last hello, and replays
 *   bun r4.ts avoid     requests with a record 2, or a router's own route record
 *   bun r4.ts paths     two ways: which is taken, and how fast it changes
 *   bun r4.ts moves     a WinBox link in use when its way breaks, and the next one
 *   bun r4.ts silent    the same for a link that nobody uses
 *
 * The lab is the ring of harness/lab.ts. One part at a time. Transcripts and
 * all frames stay in LAB_DIR; trim.ts makes the committed step file.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { seal } from "../../harness/auth.ts";
import { LAB_DIR, labSecret } from "../../harness/lab-secrets.ts";
import {
	brief,
	briefConnect,
	change,
	checkpoint,
	connect,
	entry,
	type Json,
	logoutMs,
	type Machine,
	mustOpen,
	onRestore,
	open,
	type Part,
	read,
	records,
	runPart,
	waitFor,
	write,
} from "../../harness/leg.ts";
import type { PcapFrame } from "../../harness/pcap.ts";
import { Terminal } from "../../harness/terminal.ts";
import {
	agent,
	describe,
	discover,
	framesOn,
	IDS,
	type Link,
	link,
	type Mark,
	macBytes,
	mark,
	middle,
	ping,
	ROMON,
	reachable,
	record,
	romonOf,
	routers,
	SECRETS,
	send,
	sender,
	setPort,
	sides,
	target,
	typeOf,
	undecoded,
	useIds,
} from "./ring.ts";

type Report = (row: Json) => void;
const name = process.argv[2] ?? "";
const kept: string[] = [];
const [REQUEST, REPLY, DATA] = [1, 2, 3];

/** Frames of these types on a link, and keep them for the step file. */
function take(
	case_: string,
	link: Link,
	since: Mark,
	types: number[],
	keep = false,
): PcapFrame[] {
	const frames = framesOn(link, since).filter((f) => types.includes(typeOf(f)));
	if (keep)
		for (const f of frames)
			kept.push(record(case_, link, f, frames[0]?.t ?? 0));
	return frames;
}

// ── hops ────────────────────────────────────────────────────────────────
async function hops(report: Report): Promise<void> {
	await useIds();
	const COSTS = [
		[agent, "ether2", "111"],
		[middle, "ether2", "222"],
		[middle, "ether3", "333"],
		[target, "ether2", "444"],
	] as const;
	for (const [m, nic, cost] of COSTS) await setPort(m, nic, { cost });
	await reachable();
	// The ways found with the old ids are still refreshed for a while.
	await Bun.sleep(3000);
	for (const m of [agent, target]) {
		const case_ = `discover from ${m.name}`;
		const since = mark();
		const cli = await discover(m);
		await Bun.sleep(200);
		const on = (link: Link) =>
			take(case_, link, since, [REQUEST, REPLY], m === agent);
		const [l1, l2] = [on("l1"), on("l2")];
		const distinct = (frames: PcapFrame[]) => {
			const count = new Map<string, number>();
			for (const f of frames) {
				const key = JSON.stringify(describe(f));
				count.set(key, (count.get(key) ?? 0) + 1);
			}
			return [...count].map(([k, n]) => ({ times: n, ...JSON.parse(k) }));
		};
		report({
			case: case_,
			cli,
			l1: distinct(l1),
			l2: distinct(l2),
			"not decoded": undecoded([...l1, ...l2]),
		});
	}
	for (const size of [32, 1428, 1429, 1436, 1440, 2860, 2861, 3000]) {
		const case_ = `ping of ${size}`;
		const since = mark();
		const received = await ping({ size: String(size) });
		await Bun.sleep(150);
		const keep = [32, 1429].includes(size);
		report({
			case: case_,
			received,
			l1: take(case_, "l1", since, [DATA], keep).map(describe),
			l2: take(case_, "l2", since, [DATA], keep).map(describe),
		});
	}
	{
		const case_ = "ping of the middle router";
		const since = mark();
		const received = await ping({ id: IDS.middle });
		await Bun.sleep(150);
		report({
			case: case_,
			received,
			l1: take(case_, "l1", since, [DATA]).map(describe),
			"on l2": take(case_, "l2", since, [DATA]).length,
		});
	}
}

// ── relay ───────────────────────────────────────────────────────────────
const PASS = labSecret("lab-target");
const active = async (m: Machine) =>
	(await m.rows("/user/active"))
		.filter((r) => r["name"]?.startsWith("lab-"))
		.map((r) => `${r["name"]} ${r["via"]}${r["by-romon"] ? " by-romon" : ""}`);
async function relay(report: Report): Promise<void> {
	await useIds();
	await reachable();
	const s = await open("two hops", agent, "lab-agent");
	let since = mark();
	const c = await connect(s, "connect over two hops");
	const first = await mustOpen(s, "a link");
	const identity = await read(s, first, "identity");
	const reply = records.findLast(
		(r) => r.direction === "rx" && entry(r, "0xff001c") !== undefined,
	);
	report({
		case: "a link over two hops",
		connect: briefConnect(c),
		identity: brief(identity),
		"msg-proxy strings in the reply's trace": (
			((reply && entry(reply, "0xff001c")) as string[]) ?? []
		).filter((x) => x.startsWith("msg-proxy")).length,
		"sessions on agent, middle, target": await Promise.all(
			[agent, middle, target].map(active),
		),
		"first frames": [
			...take("connect", "l1", since, [DATA], true).slice(0, 4),
			...take("connect", "l2", since, [DATA], true).slice(0, 4),
		].map(describe),
	});
	since = mark();
	const { terminal: t } = await Terminal.open(s, {
		prefix: [2, first],
		pass: PASS,
	});
	if (!t) throw new Error("r4: no terminal");
	await t.readUntil((x) => x === "prompt", 5000);
	await t.type(":for i from=1 to=400 do={:put $i}\r");
	await t.readUntil((x) => x === "prompt" && /\n400\r/.test(t.output), 8000);
	const sizes = new Map<number, number>();
	for (const f of framesOn("l2", since))
		if (typeOf(f) === DATA && sender(f) === "target.ether2")
			sizes.set(f.bytes.length, (sizes.get(f.bytes.length) ?? 0) + 1);
	report({
		case: "a terminal through it, 400 lines",
		"all lines came": /\n400\r/.test(t.output),
		"largest frames of the target": [...sizes]
			.sort((a, b) => b[0] - a[0])
			.slice(0, 3)
			.map(([bytes, times]) => ({ bytes, times })),
		"flags of pieces": [
			...new Set(framesOn("l2", since).filter((f) => typeOf(f) === DATA).map((f) => f.bytes[59])),
		],
	});
	await t.close();
	const breaks: Array<[string, () => Promise<void>, () => Promise<void>, number]> = [
		["the far link down for 2 s", () => link(middle, "ether3", false), () => link(middle, "ether3", true), 2000],
		["the far link down", () => link(middle, "ether3", false), () => link(middle, "ether3", true), 0],
		[
			"RoMON off on the middle router",
			() => write(middle, "POST", ROMON, { enabled: "no" }),
			() => write(middle, "POST", ROMON, { enabled: "yes" }),
			0,
		],
	];
	for (const [case_, off, on, forMs] of breaks) {
		const l = await mustOpen(s, case_);
		await read(s, l, "before");
		const at = checkpoint();
		onRestore(on);
		await off();
		const asked = Date.now();
		const request = read(s, l, case_);
		if (forMs > 0) {
			await Bun.sleep(forMs);
			await on();
		}
		const outcome = brief(await request);
		const ended = await waitFor(() => logoutMs(at, "two hops", l) !== null, 9000);
		const refused = forMs > 0 ? null : briefConnect(await connect(s, `${case_}, a new connect`));
		report({
			case: case_,
			"a read sent right after it": outcome,
			"logout, ms after the break": ended ? logoutMs(at, "two hops", l) : null,
			"watched, ms": Date.now() - asked,
			"a new connect": refused,
		});
		if (forMs === 0) await on();
		await reachable(30_000);
	}
}

// ── secrets ─────────────────────────────────────────────────────────────
async function secrets(report: Report): Promise<void> {
	await useIds();
	const { S1, S2 } = SECRETS;
	for (const m of Object.values(routers))
		onRestore(() => write(m, "POST", ROMON, { secrets: "" }));
	const lists = async (a: string, m: string, t: string) => {
		for (const [r, v] of [[agent, a], [middle, m], [target, t]] as const)
			await write(r, "POST", ROMON, { secrets: v });
	};
	const run = async (case_: string, works: boolean) => {
		// With a wrong secret wait two hello periods, so that none is missing.
		const ms = works ? await reachable(15_000) : await Bun.sleep(11_000);
		const since = mark();
		const received = await ping();
		await Bun.sleep(200);
		const on = (l: Link) =>
			framesOn(l, since)
				.filter((f) => typeOf(f) <= DATA)
				.map(describe)
				.map((d) => ({
					type: d["type"],
					from: d["from"],
					secret: d["secret"] ?? "plain",
					sequence: d["sequence"] ?? 0,
				}))
				.slice(0, 8);
		report({ case: case_, "worked after, ms": ms ?? null, received, l1: on("l1"), l2: on("l2") });
	};
	await lists(S1, S1, S1);
	await run("S1 on all three", true);
	await lists(S1, S1, "");
	await setPort(middle, "ether3", { secrets: "" });
	await run("S1 on agent and middle, none on the target", false);
	await setPort(middle, "ether3", { secrets: S2 });
	await lists(S1, S1, S2);
	await run("S1 on the near link, S2 on the far one", true);
	await lists("", "", S2);
	await run("none on the near link, S2 on the far one", true);
	await setPort(middle, "ether3", { secrets: "" });
	await lists(S1, "", S1);
	await run("S1 on both ends, none on the middle router", false);
}

// ── hello ───────────────────────────────────────────────────────────────
const HELLO = 5;
async function hello(report: Report): Promise<void> {
	await useIds();
	const { S1 } = SECRETS;
	for (const m of Object.values(routers))
		await change(m, ROMON, { secrets: S1 }, { secrets: "" });
	await reachable();
	const since = mark();
	await discover(agent, 2);
	await Bun.sleep(300);
	const asked = framesOn("l1", since).filter(
		(f) => typeOf(f) === REQUEST && sender(f) === "agent.ether2",
	);
	const near = asked.find((f) => f.bytes[54] === 0);
	const far = asked.find((f) => f.bytes[54] === 1);
	if (!near || !far) throw new Error("r4: no request of the agent to copy");
	// Two hellos more of each, so that the last ones are known.
	await Bun.sleep(6000);
	// From here on only we speak as the agent.
	await change(agent, ROMON, { enabled: "no" }, { enabled: "yes" });
	await Bun.sleep(300);
	/** The middle router's own ends of both links: one clock for all times. */
	const last = (l: Link, from: string, when: Mark) =>
		framesOn(l, when, 1).findLast(
			(f) => typeOf(f) === HELLO && sender(f) === from,
		);
	const own = last("l1", "agent.ether2", since);
	const targets = last("l2", "target.ether2", since);
	if (!own || !targets) throw new Error("r4: no hello to copy");
	let n = Buffer.from(own.bytes).readBigUInt64BE(18) + 1000n;
	const ours = (f: PcapFrame) => {
		n += 1n;
		return seal(Buffer.from(f.bytes), n, S1);
	};
	/** What the middle router did with a request for itself and a far one. */
	const probe = async () => {
		const from = mark();
		send(middle, "ether2", [ours(near), ours(far)]);
		await Bun.sleep(150);
		const [l1, l2] = [framesOn("l1", from, 1), framesOn("l2", from, 1)];
		const at = l1.find((f) => sender(f) === "agent.ether2")?.t ?? 0;
		const replies = l1.filter(
			(f) => typeOf(f) === REPLY && sender(f) === "middle.ether2",
		);
		const of = (id: string) =>
			replies.filter((f) => describe(f)["id at 48"] === id).length;
		return {
			at,
			"answers itself": of("middle"),
			"floods to l2": l2.filter(
				(f) => typeOf(f) === REQUEST && sender(f) === "middle.ether3",
			).length,
			"target answers on l2": l2.filter(
				(f) => typeOf(f) === REPLY && sender(f) === "target.ether2",
			).length,
			"and that comes back": of("target"),
		};
	};
	const seconds: Json[] = [];
	for (let t = 0; t < 24; t++) {
		const { at, ...did } = await probe();
		seconds.push({ "s after the last hello": Math.round((at - own.t) * 100) / 100, ...did });
		await Bun.sleep(t < 16 ? 850 : 500);
	}
	// Only where something changes.
	const same = (a?: Json, b?: Json) => {
		const of = ({ "s after the last hello": _, ...x }: Json = {}) => JSON.stringify(x);
		return of(a) === of(b);
	};
	report({
		case: "no more hellos of the agent",
		probes: seconds.length,
		changes: seconds.filter(
			(x, i) => !same(x, seconds[i - 1]) || !same(x, seconds[i + 1]),
		),
	});
	const then = async (case_: string, frames: Buffer[]) => {
		const from = mark();
		if (frames.length > 0) send(middle, "ether2", frames);
		await Bun.sleep(250);
		const back = framesOn("l1", from, 1)
			.filter((f) => sender(f) === "middle.ether2" && typeOf(f) !== HELLO)
			.map(typeOf);
		const { at: _, ...did } = await probe();
		report({ case: case_, "answer to it, types": back, ...did });
	};
	await then("the agent's last hello once more", [Buffer.from(own.bytes)]);
	await then("the target's last hello, from the other link", [Buffer.from(targets.bytes)]);
	await then("a new hello of the agent", [ours(own)]);
	const list = `${S1},${SECRETS.S2}`;
	await write(middle, "POST", ROMON, { secrets: list });
	await then("the middle router's list changed", []);
	await then("the agent's last hello after that", [Buffer.from(own.bytes)]);
	await then("the target's last hello after that", [Buffer.from(targets.bytes)]);
	await then("a new hello of the agent after that", [ours(own)]);
}

// ── avoid ───────────────────────────────────────────────────────────────
/** Requests of our own, as the agent's, with one record more. */
async function avoid(report: Report): Promise<void> {
	await useIds();
	await reachable();
	const since = mark();
	await discover(agent, 2);
	await Bun.sleep(300);
	const asked = framesOn("l1", since).filter(
		(f) => typeOf(f) === REQUEST && sender(f) === "agent.ether2",
	);
	const requests = {
		"no hops": asked.find((f) => f.bytes[54] === 0),
		"one hop": asked.find((f) => f.bytes[54] === 1),
	};
	// The agent's own requests have ended by now.
	await Bun.sleep(1000);
	const record2 = (id: string) => Buffer.concat([Buffer.from([2, 6]), macBytes(id)]);
	const route = (id: string) =>
		Buffer.concat([Buffer.from([1, 34]), macBytes(id), Buffer.alloc(28)]);
	const MORE: Array<[string, Buffer]> = [
		["nothing more", Buffer.alloc(0)],
		["record 2 with an id nobody has", record2("02:00:00:00:00:99")],
		["record 2 with the middle router's id", record2(IDS.middle)],
		["record 2 with the target's id", record2(IDS.target)],
		["a route record of the middle router", route(IDS.middle)],
		["a route record of the target", route(IDS.target)],
		["nothing more, again", Buffer.alloc(0)],
	];
	for (const [which, f] of Object.entries(requests)) {
		if (!f) throw new Error(`r4: no request with ${which}`);
		for (const [what, more] of MORE) {
			const b = Buffer.concat([Buffer.from(f.bytes), more]);
			b.writeUInt16BE(b.length, 16);
			const from = mark();
			send(middle, "ether2", [b]);
			await Bun.sleep(200);
			const replies = framesOn("l1", from, 1).filter((x) => typeOf(x) === REPLY).map(describe);
			const of = (id: string) => replies.filter((r) => r["id at 48"] === id).length;
			report({
				request: which,
				with: what,
				"the middle router answers": of("middle"),
				"the target answers": of("target"),
				"floods to l2": framesOn("l2", from, 1).filter((x) => typeOf(x) === REQUEST).length,
			});
		}
	}
}

// ── paths ───────────────────────────────────────────────────────────────
/** Which links carried data frames since then, by sender. */
const used = (since: Mark) => {
	const of: Record<string, number> = {};
	for (const l of ["l1", "l2", "l3"] as const)
		for (const f of framesOn(l, since))
			if (typeOf(f) === DATA) {
				const key = `${l} ${sender(f).split(".")[0]}`;
				of[key] = (of[key] ?? 0) + 1;
			}
	return of;
};
async function ring(costOfDirect: string): Promise<void> {
	await useIds();
	await setPort(agent, "ether3", { cost: costOfDirect });
	await setPort(target, "ether3", { cost: costOfDirect });
	onRestore(() => link(agent, "ether3", false));
	await link(agent, "ether3", true);
	await reachable();
	await Bun.sleep(1500);
}
async function paths(report: Report): Promise<void> {
	await ring("100");
	const one = async (case_: string, more: Json = {}) => {
		const since = mark();
		const received = await ping();
		await Bun.sleep(200);
		report({ case: case_, received, used: used(since), ...more });
	};
	let since = mark();
	const cli = await discover(agent);
	const seen = (["l1", "l2", "l3"] as const).flatMap((l) =>
		take("ring", l, since, [REQUEST, REPLY], true).map((f) => ({ l, d: describe(f) })),
	);
	const avoid = seen.filter(({ d }) =>
		(d["records"] as Json[]).some((r) => r["tag"] !== undefined && r["id"] !== undefined),
	);
	report({
		case: "discover in the ring",
		cli,
		"requests and replies": seen.length,
		"with a record 2": avoid.length,
		"one of them": avoid[0] ?? null,
		"requests, by link, sender, hops and byte 56": Object.fromEntries(
			Map.groupBy(
				seen.filter(({ d }) => d["type"] === REQUEST),
				({ l, d }) =>
					`${l} ${d["from"]} for ${d["id at 42"]}, ${(d["hops"] as unknown[]).length} hops, ${d["byte 56"]}`,
			)
				.entries()
				.map(([k, v]) => [k, v.length]),
		),
	});
	await one("equal costs of 100 a port");
	/** Pings until the way is the other one. */
	const until = async (case_: string, wanted: Link, act: () => Promise<void>) => {
		await act();
		const t0 = performance.now();
		let [lost, tries] = [0, 0];
		let now: Record<string, number> = {};
		while (performance.now() - t0 < 30_000) {
			since = mark();
			tries++;
			const ok = (await ping({ interval: "300ms" })) > 0;
			if (!ok) lost++;
			now = used(since);
			if (ok && now[`${wanted} agent`]) break;
			await Bun.sleep(200);
		}
		report({
			case: case_,
			wanted,
			"ms until a ping took it": Math.round(performance.now() - t0),
			tries,
			lost,
			used: now,
		});
	};
	const cost = (c: string) => async () => {
		await setPort(agent, "ether3", { cost: c });
	};
	await until("1000 on the agent's direct port", "l1", cost("1000"));
	await until("and 100 again", "l3", cost("100"));
	onRestore(() => link(target, "ether3", true));
	await until("the direct link down at the target", "l1", () => link(target, "ether3", false));
	await until("and up again", "l3", () => link(target, "ether3", true));
}

// ── moves and silent ────────────────────────────────────────────────────
const far = (up: boolean) => link(middle, "ether3", up);
/** Ask for the ways anew until a ping goes over the middle router, both ways. */
async function overTheMiddle(): Promise<void> {
	const ok = await waitFor(
		async () => {
			await Promise.all([discover(agent, 1), discover(target, 1)]);
			const since = mark();
			await ping();
			await Bun.sleep(150);
			const now = used(since);
			return Boolean(now["l1 agent"] && now["l2 target"]);
		},
		30_000,
		200,
	);
	if (!ok) throw new Error("r4: no way over the middle router");
}
/** End every link at the target, so that none has news for another. */
async function endLinks(): Promise<void> {
	const links = async () =>
		(await target.rows("/user/active")).filter((r) => r["by-romon"]);
	for (const r of await links())
		await write(target, "POST", "/user/active/remove", { numbers: r[".id"] });
	if (!(await waitFor(async () => (await links()).length === 0, 5000, 200)))
		throw new Error("r4: a link did not end");
	await Bun.sleep(500);
}
async function begin() {
	await ring("1000");
	onRestore(() => far(true));
	onRestore(endLinks);
	return open("moves", agent, "lab-agent");
}

/** A link in use when its way breaks, and then a new one. */
async function moves(report: Report): Promise<void> {
	const s = await begin();
	const CASES: Array<[string, Machine[]]> = [
		["nobody asks for the ways", []],
		["a discover on the agent, 1 s after the break and before each connect", [agent]],
		["the same on the agent and the target", [agent, target]],
	];
	for (const [case_, askers] of CASES) {
		await endLinks();
		await overTheMiddle();
		const l = await mustOpen(s, case_);
		await read(s, l, "before");
		await Bun.sleep(300);
		const at = checkpoint();
		const since = mark();
		await far(false);
		const t0 = performance.now();
		const ms = () => Math.round(performance.now() - t0);
		const ask = () => Promise.all(askers.map((m) => discover(m, 1)));
		const asked = askers.length > 0 ? Bun.sleep(1000).then(ask) : undefined;
		const reads: Json[] = [];
		while (ms() < 9000 && logoutMs(at, "moves", l) === null) {
			const sent = ms();
			const o = brief(await read(s, l, case_));
			reads.push({ "sent at, ms": sent, status: o["status"], ms: o["ms"] });
			if (o["status"] === "ok" && ms() > 3000) break;
			await Bun.sleep(200);
		}
		await asked;
		const logout = logoutMs(at, "moves", l);
		const connects: Json[] = [];
		while (logout !== null && ms() < 40_000) {
			if (connects.length > 0) await ask();
			const sent = ms();
			const c = briefConnect(await connect(s, `${case_}, a new one`));
			connects.push({ "sent at, ms": sent, status: c["status"], ms: c["ms"] });
			if (c["status"] === "open") break;
		}
		report({
			case: case_,
			"logout, ms after the break": logout,
			reads,
			"new connects": connects,
			...sides(since),
		});
		await far(true);
	}
}

/**
 * One link, no other, and nothing sent on it while its way breaks. Both ends
 * send an ack 10, 20, 30 s after the open and look there when they last heard
 * from the other one. The ways were asked for just before the open, so they are
 * asked for again about 21 s after it.
 */
async function silent(report: Report): Promise<void> {
	const s = await begin();
	const CASES: Array<[string, number, number]> = [
		["the way breaks right after the open", 300, 42_000],
		["12 s after it", 12_000, 30_000],
	];
	for (const [case_, openMs, watchMs] of CASES) {
		await endLinks();
		await overTheMiddle();
		const since = mark();
		const l = await mustOpen(s, case_);
		await Bun.sleep(openMs);
		const at = checkpoint();
		await far(false);
		await waitFor(() => logoutMs(at, "moves", l) !== null, watchMs, 250);
		const logout = logoutMs(at, "moves", l);
		const after = logout === null ? brief(await read(s, l, "after")) : null;
		await Bun.sleep(200);
		report({
			case: case_,
			"logout, ms after the break": logout,
			"a read after the watch": after,
			"watched, ms": watchMs,
			...sides(since),
		});
		await far(true);
	}
}

// ── running ─────────────────────────────────────────────────────────────
const ID = "/tool/romon/set id=02:AA:00:00:00:01";
const MOVING = [
	"/tool/romon/port/add interface=ether3 cost=1000",
	"/interface/set numbers=ether3 disabled=no",
	"/user/active/remove numbers=*10",
];
const PARTS: Record<string, Pick<Part, "body" | "commands">> = {
	hops: {
		body: hops,
		commands: [
			ID,
			"/tool/romon/port/add interface=ether2 cost=111",
			`/tool/romon/ping id=${IDS.target} count=1 size=1428`,
			"/tool/romon/discover duration=2s",
		],
	},
	relay: {
		body: relay,
		commands: [
			ID,
			"/interface/set numbers=ether3 disabled=yes",
			"/tool/romon/set enabled=no",
		],
	},
	secrets: {
		body: secrets,
		commands: [
			"/tool/romon/set secrets=PLACEHOLDER",
			"/tool/romon/port/add interface=ether3 secrets=PLACEHOLDER",
		],
	},
	hello: {
		body: hello,
		commands: ["/tool/romon/set secrets=PLACEHOLDER", "/tool/romon/set enabled=no"],
	},
	avoid: { body: avoid, commands: [ID] },
	paths: {
		body: paths,
		commands: [
			"/tool/romon/port/add interface=ether3 cost=1000",
			"/interface/set numbers=ether3 disabled=no",
		],
	},
	moves: { body: moves, commands: MOVING },
	silent: { body: silent, commands: MOVING },
};
const part = PARTS[name];
if (!part) throw new Error(`usage: r4.ts ${Object.keys(PARTS).join("|")}`);
const transcripts = join(LAB_DIR, "transcripts/r4");
mkdirSync(transcripts, { recursive: true });
await runPart({
	dir: import.meta.dir,
	leg: "r4",
	name,
	transcripts,
	commands: part.commands,
	snapshot: async () => {
		const of: Json = {};
		for (const [n, m] of Object.entries(routers)) {
			const romon = await romonOf(m);
			of[n] = {
				enabled: romon["enabled"],
				id: romon["id"],
				"without secrets": romon["secrets"] === "",
				ports: (await m.rows("/tool/romon/port"))
					.filter((p) => p["dynamic"] !== "true")
					.map((p) => [p["interface"], p["cost"], p["secrets"] === ""]),
				"disabled links": (await m.rows("/interface"))
					.filter((i) => i["disabled"] === "true")
					.map((i) => i["name"]),
				mtu: (await m.rows("/interface"))
					.filter((i) => i["type"] === "ether")
					.map((i) => i["mtu"]),
			};
		}
		return of;
	},
	// As lab-setup.ts leaves the ring.
	ready: (before) =>
		Object.entries(before).every(([n, r]) =>
			Bun.deepEquals(r, {
				enabled: "true",
				id: "00:00:00:00:00:00",
				"without secrets": true,
				ports: [["all", "100", true]],
				"disabled links": n === "agent" ? ["ether3"] : [],
				mtu: ["1500", "1500", "1500"],
			}),
		),
	body: part.body,
});
if (kept.length > 0)
	writeFileSync(
		join(transcripts, `step-r4-${name}-frames.jsonl`),
		`${kept.join("\n")}\n`,
	);
process.exit(0);
