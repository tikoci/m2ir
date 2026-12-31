/**
 * W5: the WinBox terminal through a RoMON relay link (#24 question 6). T1
 * grounded it on a direct session. One part per run:
 *
 *   bun w5.ts same     each message on a direct session and through a link
 *   bun w5.ts flow     the 8192-byte window, the same way
 *   bun w5.ts flood    output faster than the overlay takes it
 *   bun w5.ts held     output still held back when the shell ends
 *   bun w5.ts stop     what Ctrl-C prints, by the command it stops
 *   bun w5.ts ids      terminals of several links, sessions and routers at once
 *   bun w5.ts rights   whose policies count, and what the target lists and logs
 *   bun w5.ts ends     what becomes of a terminal and its command
 *   bun w5.ts after    whether a command outlives its terminal
 *   bun w5.ts limit    whose terminals take the 25 places
 *   bun w5.ts break    the overlay path goes away during output
 *   bun w5.ts chunks   messages whose last chunk is full, on the wire
 *   bun w5.ts idle     what keeps a link with a terminal alive, up to 9 minutes
 *
 * Run one part at a time: every session on the target hears of every link that
 * ends, and that counts as data for `idle`. Nothing is ever typed at a password
 * prompt but Ctrl-C.
 */
import { mkdirSync } from "node:fs";
import { type AddressInfo, connect, createServer } from "node:net";
import { join } from "node:path";
import {
	type EncEntry,
	encBytes,
	encStr,
	encU32,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { LAB_DIR, labSecret } from "../../harness/lab-secrets.ts";
import {
	add,
	agent,
	brief,
	change,
	entry,
	type Json,
	type Machine,
	mustOpen,
	now,
	onRestore,
	open,
	type Part,
	records,
	runPart,
	sessions,
	target,
	waitFor,
	write,
} from "../../harness/leg.ts";
import { type AgentSession, linkPath } from "../../harness/relay.ts";
import {
	CMD_TERMINAL_CLOSE,
	CMD_TERMINAL_DATA,
	CMD_TERMINAL_RESIZE,
	NEW_PROMPT,
	plainText,
	TERMINAL,
	Terminal,
} from "../../harness/terminal.ts";

const [STD_ID, REMOVEOBJ] = [0xfe0001, 0xfe0006];
const SESSIONS = [13, 4];
type Report = (row: Json) => void;
const name = process.argv[2] ?? "";
/** Every row of a part has this name. */
const ME = `w5-${name}`;
/** In log lines, which stay on the router after the part. */
const RUN = Date.now().toString(36);

const addUser = (m: Machine, user = ME, group = "full") =>
	add(m, "/user", { name: user, group, password: labSecret(user) });
const activeRows = async (m: Machine, user = ME) =>
	(await m.rows("/user/active")).filter((r) => r["name"] === user);
const size = (columns: number, rows: number) => [
	encU32(5, columns),
	encU32(6, rows),
];
const typed = encStr(7, "vt102");
const password = (user = ME) => encStr(1, labSecret(user));

/** Where a terminal is opened: a session, and [2, link] or nothing. */
interface Place {
	s: AgentSession;
	prefix: number[];
}
const direct = async (label: string, user = ME, to = target): Promise<Place> => ({
	s: await open(label, to, user),
	prefix: [],
});
async function relayed(
	label: string,
	user = ME,
	s?: AgentSession,
): Promise<Place & { link: number; row: string; s: AgentSession }> {
	const known = new Set((await activeRows(target, user)).map((r) => r[".id"]));
	const via = s ?? (await open(label, agent, "lab-agent"));
	const link = await mustOpen(via, label, user);
	const added = (await activeRows(target, user)).filter(
		(r) => !known.has(r[".id"]) && r["by-romon"] !== undefined,
	);
	if (added.length !== 1 || !added[0]?.[".id"])
		throw new Error(`w5: ${added.length} new rows for one link`);
	return { s: via, prefix: [2, link], link, row: added[0][".id"] };
}
/** Both ways to the target, for a part that compares them. */
const both = async (): Promise<Array<[string, Place]>> => [
	["direct", await direct("direct")],
	["relayed", await relayed("relayed")],
];

/** Take output for `ms`, acknowledging all of it unless told not to. */
async function pump(
	t: Terminal,
	ms: number,
	o: { acknowledge?: boolean; until?: () => boolean } = {},
): Promise<Array<[ms: number, bytes: number]>> {
	const chunks: Array<[number, number]> = [];
	const t0 = performance.now();
	while (performance.now() - t0 < ms && !o.until?.()) {
		const n = await t.poll({ answerProbes: false });
		if (n > 0) {
			chunks.push([Math.round(performance.now() - t0), n]);
			if ((o.acknowledge ?? true) && t.state !== "closed")
				await t.acknowledge();
		}
		await Bun.sleep(3);
	}
	return chunks;
}
async function openTerminal(p: Place, fields: EncEntry[], screen = [100, 30]) {
	const [columns, rows] = screen as [number, number];
	return Terminal.open(p.s, {
		prefix: p.prefix,
		pass: "",
		columns,
		rows,
		fields,
	});
}
/** Opened, and read until something else than "busy". */
async function start(p: Place, user = ME, waitMs = 3000): Promise<Terminal> {
	const { terminal: t, outcome } = await openTerminal(p, [
		password(user),
		...size(100, 30),
		typed,
	]);
	if (!t) throw new Error(`w5: no terminal, ${JSON.stringify(brief(outcome))}`);
	await t.readUntil((x) => x === "prompt", waitMs);
	return t;
}
async function ready(p: Place, user = ME): Promise<Terminal> {
	const t = await start(p, user);
	if (t.state !== "prompt")
		throw new Error(`w5: ${t.state} instead of a prompt`);
	return t;
}
/** Send as a request, whatever a client would do, to see the answer. */
const ask = (
	p: Place,
	cmd: number,
	id: number,
	fields: EncEntry[],
	note: string,
) =>
	p.s.request(
		[...p.prefix, TERMINAL],
		cmd,
		[encU32(STD_ID, id), ...fields],
		{ note, timeoutMs: 1500 },
	);
type Rec = (typeof records)[number];
const keysOf = (r: Rec) =>
	r.decode.ok
		? (r.decode.entries as Array<{ key: string; tcode: string }>)
				.map((e) => `${e.key} ${e.tcode}`)
				.sort()
		: [];
const text = (s: string) => new TextEncoder().encode(s);
const lines = (n: number) =>
	`:for i from=1 to=${n} do={:put "line $i of a long output"}`;
/** Lines of `lines` that came, and whether they are 1, 2, 3 and so on. */
const counted = (t: Terminal, at: number): [number, boolean] => {
	const all = [
		...plainText(t.output.slice(at)).matchAll(/line (\d+) of a long output\r\n/g),
	];
	return [all.length, all.every((m, i) => Number(m[1]) === i + 1)];
};

// ── same ────────────────────────────────────────────────────────────────
async function same(report: Report): Promise<void> {
	await addUser(target);
	const run = async ([label, p]: [string, Place]) => {
		const steps: Array<{ step: string; seen: Json; keys: string[][]; ms: Json }> =
			[];
		/** What came for `step`: outcome, output, keys of every new message. */
		const step = async (what: string, act: () => Promise<Json>, ms: Json = {}) => {
			const from = records.length;
			const seen = await act();
			const got = records
				.slice(from)
				.filter((r) => r.direction === "rx" && r.session === label);
			steps.push({
				step: what,
				seen,
				keys: [...new Set(got.map((r) => keysOf(r).join()))]
					.map((k) => k.split(","))
					.sort(),
				ms,
			});
		};
		const status = async (o: ReturnType<typeof ask>) => {
			const { ms: _ms, ...rest } = brief(await o);
			return rest;
		};
		let t: Terminal | null = null;
		const need = () => {
			if (!t) throw new Error("w5: no terminal");
			return t;
		};
		const login = async (fields: EncEntry[], until: (t: Terminal) => boolean) => {
			const o = await openTerminal(p, fields);
			t = o.terminal;
			const own = need();
			const t0 = performance.now();
			while (!until(own) && performance.now() - t0 < 4000) {
				// Answers the questions for the cursor.
				if ((await own.poll()) > 0) await own.acknowledge();
				await Bun.sleep(3);
			}
			return Math.round(performance.now() - t0);
		};
		/** Output after `act`, until it is quiet for a while. */
		const output = async (act: () => Promise<unknown>, ms = 300) => {
			const at = need().output.length;
			await act();
			await pump(need(), ms);
			return need().output.slice(at);
		};
		const full = [password(), ...size(100, 30), typed];
		const timing: Json = {};
		await step(
			"login, to the prompt",
			async () => {
				timing["ms to the prompt"] = await login(full, (x) => x.state === "prompt");
				return { state: need().state, output: need().output };
			},
			timing,
		);
		await step("input with the count", async () => ({
			output: await output(() => need().type(':put ("ran " . (40+2))\r')),
		}));
		await step("input as a request, without key 3", async () => {
			const answer = status(
				ask(p, CMD_TERMINAL_DATA, need().id, [encBytes(2, text("/\r"))], "input"),
			);
			return { answer: await answer, output: await output(async () => null) };
		});
		await step("resize to 60 by 20, then a long line", async () => ({
			answer: await status(
				ask(p, CMD_TERMINAL_RESIZE, need().id, size(60, 20), "resize"),
			),
			output: await output(() => need().type("a".repeat(200))),
			"after Ctrl-C": await output(() => need().type("\x03")),
		}));
		await step("a running command stopped with interrupt()", async () => {
			await need().type(":delay 9s\r");
			await pump(need(), 200);
			const at = need().output.length;
			return {
				state: await need().interrupt(1500),
				output: need().output.slice(at),
			};
		});
		await step("an id nobody has", async () => ({
			answer: await status(ask(p, CMD_TERMINAL_DATA, 0xffff, [], "nobody")),
		}));
		await step("a command nobody has", async () => ({
			answer: await status(ask(p, 0x0a0069, need().id, [], "0x0a0069")),
		}));
		await step("close, as a request", async () => ({
			answer: await status(ask(p, CMD_TERMINAL_CLOSE, need().id, [], "close")),
		}));
		await step("close again", async () => ({
			answer: await status(ask(p, CMD_TERMINAL_CLOSE, need().id, [], "again")),
		}));
		for (const [what, keys] of [
			["/quit", "/quit\r"],
			["Ctrl-D", "\x04"],
		] as const)
			await step(what, async () => {
				await login(full, (x) => x.state === "prompt");
				const out = await output(() => need().type(keys), 400);
				return { output: out, state: need().state };
			});
		await step("login without a size, questions answered", async () => {
			const ms = await login([password(), typed], (x) => x.state === "prompt");
			timing["ms to the prompt without a size"] = ms;
			const asked = need().output.split("\x1b[6n").length - 1;
			await need().close();
			return { state: need().state, "cursor questions": asked };
		});
		await step("login with a wrong password", async () => {
			await login(
				[encStr(1, "not-the-password"), ...size(100, 30), typed],
				(x) => x.state === "login",
			);
			await need().close();
			return { state: need().state, output: need().output };
		});
		// From a key to its echo, one at a time.
		await login(full, (x) => x.state === "prompt");
		const echoes: number[] = [];
		for (let i = 0; i < 60; i++) {
			const [at, t0] = [need().output.length, performance.now()];
			await need().type("a");
			while (need().output.length === at && performance.now() - t0 < 1000) {
				await need().poll({ answerProbes: false });
				await Bun.sleep(0);
			}
			echoes.push(performance.now() - t0);
			if (i % 20 === 19) {
				await need().type("\x03");
				await pump(need(), 100);
			}
		}
		await need().close();
		echoes.sort((a, b) => a - b);
		timing["ms from a key to its echo, median and longest of 60"] = [
			echoes[30],
			echoes.at(-1),
		].map((x) => Math.round((x ?? 0) * 10) / 10);
		return { steps, timing };
	};
	const [d, r] = await both();
	if (!d || !r) return;
	// The first login of a user prints the critical log lines so far.
	await (await ready(d[1])).close();
	const [one, two] = [await run(d), await run(r)];
	for (const [i, a] of one.steps.entries()) {
		const b = two.steps[i];
		if (!b) continue;
		const only = (x: string[][], y: string[][]) => [
			...new Set(x.flat().filter((k) => !y.flat().includes(k))),
		];
		const equal = JSON.stringify(a.seen) === JSON.stringify(b.seen);
		const { output, ...short } = a.seen;
		report({
			case: a.step,
			"same answer and output": equal,
			...(equal
				? {
						seen: {
							...short,
							...(typeof output === "string"
								? { "bytes of output": output.length }
								: {}),
						},
					}
				: { direct: a.seen, relayed: b.seen }),
			"kinds of message": [a.keys.length, b.keys.length],
			"keys only relayed": only(b.keys, a.keys),
			"keys only direct": only(a.keys, b.keys),
		});
	}
	report({ case: "time", direct: one.timing, relayed: two.timing });
}

// ── flow ────────────────────────────────────────────────────────────────
async function flow(report: Report): Promise<void> {
	await addUser(target);
	for (const [label, p] of await both()) {
		const t = await ready(p);
		await pump(t, 100);
		await t.type(`${lines(2500)}\r`);
		let acked = t.received;
		const step = async (what: string, count: number | null) => {
			const before = t.received;
			if (count !== null) await t.acknowledge(count);
			const chunks = await pump(t, 350, { acknowledge: false });
			acked = count ?? acked;
			report({
				case: `${label}: ${what}`,
				"not acknowledged before": before - acked,
				"came then": chunks.reduce((n, [, b]) => n + b, 0),
				"not acknowledged after": t.received - acked,
			});
		};
		await step("nothing sent", null);
		await step("still nothing", null);
		await step("8193 left", t.received - 8193);
		await step("8192 left", t.received - 8192);
		await step("all", t.received);
		await step("one too many", t.received + 1);
		await step("all, after that", t.received);
		await step("count of zero", 0);
		await step("all, after zero", t.received);
		await t.close();
	}
	for (const n of [1500, 20_000])
		for (const [label, p] of await both()) {
			const t = await ready(p);
			await pump(t, 100);
			const [at, before, t0] = [
				t.output.length,
				t.received,
				performance.now(),
			];
			await t.type(`${lines(n)}\r`);
			const last = `line ${n} of a long output\r\n`;
			await pump(t, 20_000, { until: () => t.output.slice(-400).includes(last) });
			const ms = Math.round(performance.now() - t0);
			await pump(t, 200);
			report({
				case: `${label}: ${n} lines, acknowledged after every read`,
				"lines, and all in order": counted(t, at),
				bytes: t.received - before,
				ms,
				state: t.state,
			});
			await t.close();
		}
}

// ── flood ───────────────────────────────────────────────────────────────
/**
 * Each line printed is a message of its own, and the window counts only the
 * bytes in them. `window` below 8192 is made by acknowledging that much less
 * than came, as a u32, which the router's gap allows.
 */
async function flood(report: Report): Promise<void> {
	await addUser(target);
	const [RUNS, MS] = [4, 2000];
	const which: Array<{
		relay: boolean;
		line: number;
		terminals?: number;
		window?: number;
	}> = [
		{ relay: false, line: 2 },
		{ relay: false, line: 7 },
		...[2, 7, 27, 80].map((line) => ({ relay: true, line })),
		{ relay: true, line: 27, terminals: 4 },
		{ relay: true, line: 7, window: 700 },
		...[2, 7, 27, 80].map((line) => ({ relay: true, line, window: 0 })),
	];
	const cases = which.map((c) => ({ terminals: 1, window: 8192, ...c, runs: [] as Json[] }));
	// In turn, so that no case has the router to itself.
	for (let run = 0; run < RUNS; run++)
		for (const c of cases) {
			const label = `${JSON.stringify([c.relay, c.line, c.terminals, c.window])} ${run}`;
			const link = c.relay ? await relayed(label) : null;
			const p: Place = link ?? (await direct(label));
			const all: Terminal[] = [];
			for (let i = 0; i < c.terminals; i++) all.push(await ready(p));
			for (const t of all) await pump(t, 50);
			const from = records.length;
			const base = all.map((t) => t.received);
			const count = (t: Terminal) => (t.received - (8192 - c.window)) >>> 0;
			const ended = () =>
				records
					.slice(from)
					.find(
						(r) =>
							r.session === label &&
							r.direction === "rx" &&
							// Every session hears of every link, so this one's only.
							r.path?.[1] === link?.link &&
							entry(r, "0xff0007") === 0xfe0014,
					);
			const t0 = now();
			for (const t of all)
				await t.type(
					`:while (true) do={ :put "${"x".repeat(c.line - 2)}" }\r`,
					count(t),
				);
			while (now() - t0 < MS && !ended() && !p.s.error) {
				for (const t of all)
					if ((await t.poll({ answerProbes: false })) > 0)
						await t.acknowledge(count(t));
				await Bun.sleep(3);
			}
			const end = ended();
			const messages = records
				.slice(from)
				.filter(
					(r) =>
						r.session === label &&
						r.direction === "rx" &&
						entry(r, "0x000002") !== undefined,
				).length;
			const bytes = all.reduce((n, t, i) => n + t.received - (base[i] ?? 0), 0);
			// Stop the loops: one can outlive its terminal.
			const stopped: unknown[] = [];
			const t1 = now();
			if (!end && !p.s.error)
				for (const t of all) {
					const [at, t2] = [t.output.length, now()];
					let [fresh, until, last]: [number | null, number, boolean] = [null, t2 + 4000, false];
					await t.type("\x03", count(t));
					// With the same window, or the rest comes as a flood too. One read
					// more after the 4 s, for what came just before; the time given is
					// that of the read. A new prompt is followed for 50 ms more.
					while (!last && !ended()) {
						last = now() >= until;
						const n = await t.poll({ answerProbes: false });
						if (fresh === null && NEW_PROMPT.test(t.output.slice(at))) {
							fresh = now() - t2;
							[until, last] = [now() + 50, false];
						}
						if (n > 0) await t.acknowledge(count(t));
						await Bun.sleep(3);
					}
					if (fresh !== null) stopped.push(fresh);
					// The other terminals went with the link.
					if (ended()) break;
					if (fresh === null)
						stopped.push({ state: t.state, bytes: t.output.length - at });
					await t.close();
				}
			const late = end ? undefined : ended();
			c.runs.push({
				"link ended after, ms": end ? end.at - t0 : null,
				"link ended after the first Ctrl-C, ms": late ? late.at - t1 : null,
				...(p.s.error ? { session: p.s.error.message } : {}),
				messages,
				bytes,
				"ms from Ctrl-C to a new prompt": stopped,
			});
			// The transcript would be all lines.
			records.splice(from + (run > 0 ? 0 : 300));
			if (c.relay) await endLinks();
			await p.s.close();
			sessions.splice(sessions.indexOf(p.s), 1);
		}
	for (const { runs, ...c } of cases)
		report({
			case: `${c.relay ? "relayed" : "direct"}, lines of ${c.line} bytes, ${c.terminals} terminal${c.terminals > 1 ? "s on one link" : ""}, window ${c.window}`,
			ended: `${runs.filter((r) => r["link ended after, ms"] !== null || r["link ended after the first Ctrl-C, ms"] !== null || r["session"]).length} of ${RUNS}`,
			runs,
		});
}

// ── held ────────────────────────────────────────────────────────────────
/** By the code, output the window holds back is lost when the shell ends. */
async function held(report: Report): Promise<void> {
	await addUser(target);
	for (const [label, p] of await both())
		for (const acknowledge of [false, true])
			for (const n of [250, 350, 400, 450, 600]) {
				const t = await ready(p);
				await pump(t, 50);
				const at = t.output.length;
				const before = t.received;
				await t.type(`${lines(n)}; /quit\r`);
				// Longer than the second the overlay takes to send a lost frame again.
				await pump(t, 2500, { acknowledge, until: () => t.state === "closed" });
				const row: Json = {
					case: `${label}: ${n} lines and /quit, ${acknowledge ? "acknowledged" : "nothing acknowledged"}`,
					state: t.state,
					bytes: t.received - before,
					"lines, and all in order": counted(t, at),
				};
				if (t.state !== "closed") {
					// Now let the rest out, as a slow client would.
					await t.acknowledge();
					await pump(t, 700, { until: () => t.state === "closed" });
					row["after acknowledging"] = {
						state: t.state,
						"lines, and all in order": counted(t, at),
					};
				}
				report(row);
				if (t.state !== "closed") await t.close();
			}
}

// ── stop ────────────────────────────────────────────────────────────────
async function stop(report: Report): Promise<void> {
	await addUser(target);
	const log = `:log info "${ME} ${RUN}`;
	/** Ends a link, see `flood`. */
	const FLOOD = ":while (true) do={ :put again }\r";
	/** What is typed, and how long before Ctrl-C. */
	const cases: Array<[string, number]> = [
		["", 100],
		[":put half", 100],
		[":delay 3s\r", 300],
		[`:delay 3s; ${log} KEY"\r`, 300],
		[`:do { :delay 3s; ${log} KEY" } on-error={ ${log} KEY caught" }\r`, 300],
		[":while (true) do={ :delay 1s }\r", 300],
		[":while (true) do={ :put again; :delay 20ms }\r", 300],
		[FLOOD, 300],
		["/ping 127.0.0.1\r", 300],
		["/log/print follow\r", 300],
		["/interface/monitor-traffic ether1\r", 300],
		["/ip/service/print detail\r", 300],
		[":delay 3s\r", 0],
		[`:delay 3s; ${log} KEY"\r`, 0],
	];
	const rows: Array<[Json, string]> = [];
	for (const [label, p] of await both())
		for (const [i, [keys, wait]] of cases.entries()) {
			if (label === "relayed" && keys === FLOOD) continue;
			const key = `${label} ${i}`;
			const t = await ready(p);
			await pump(t, 100);
			const typedAt = t.output.length;
			if (keys) await t.type(keys.replaceAll("KEY", key));
			await pump(t, wait);
			const [at, before] = [t.output.length, t.state];
			await t.type("\x03");
			const chunks = await pump(t, 700);
			// A message for each line, so what matters is the end.
			const out = t.output.slice(at);
			rows.push([
				{
					case: `${label}: ${JSON.stringify(keys.replace(RUN, "RUN"))}, Ctrl-C after ${wait} ms`,
					"state before": before,
					"echo before, its end": t.output.slice(typedAt, at).slice(-60),
					"after Ctrl-C": out.slice(-250),
					bytes: out.length,
					"reads with output": chunks.length,
					state: t.state,
				},
				key,
			]);
			await t.close();
		}
	await Bun.sleep(3500);
	const logged = (await target.rows("/log")).map((r) => r["message"] ?? "");
	for (const [row, key] of rows)
		report({
			...row,
			"in the log": logged
				.filter((m) => m.startsWith(`${ME} ${RUN} ${key}`))
				.map((m) => m.slice(`${ME} ${RUN} ${key}`.length)),
		});
}

// ── ids ─────────────────────────────────────────────────────────────────
async function ids(report: Report): Promise<void> {
	await addUser(target);
	await addUser(agent);
	const a = await open("a", agent, "lab-agent");
	const one = await relayed("a, link 1", ME, a);
	const two = await relayed("a, link 2", ME, a);
	const other = await relayed("b");
	const straight = await direct("direct");
	/** The agent's own terminals are at [76] on the same session as the links. */
	const own: Place = { s: await open("agent", agent, ME), prefix: [] };
	const t1 = await ready(one);
	const t2 = await ready(two);
	const t3 = await ready(other);
	const t4 = await ready(straight);
	// Each router counts for itself: go on until one of the agent's has the
	// number of the terminal on link 1, or is past it.
	let mine = await ready(own);
	for (let i = 0; i < 200 && mine.id < t1.id; i++) {
		await mine.close();
		mine = await ready(own);
	}
	const all: Array<[string, Terminal]> = [
		["link 1", t1],
		["link 2 of the same session", t2],
		["link of another session", t3],
		["direct", t4],
		["the agent's own", mine],
	];
	const at = all.map(([, t]) => t.output.length);
	await Promise.all(
		all.map(([, t], i) =>
			t.type(`:for i from=1 to=40 do={:put "terminal ${i} "; :delay 5ms}\r`),
		),
	);
	await Promise.all(all.map(([, t]) => pump(t, 1500)));
	report({
		case: "five terminals printing at once",
		ids: Object.fromEntries(all.map(([l, t]) => [l, t.id])),
		"lines, and only its own": all.map(([, t], i) => {
			const seen = plainText(t.output.slice(at[i]))
				.split("\r\n")
				.flatMap((l) => /^\r?(terminal \d)/.exec(l)?.[1] ?? []);
			return [seen.length, seen.every((x) => x === `terminal ${i}`)];
		}),
	});
	for (const [label, p] of [
		["link 2 of the same session", two],
		["a link of another session", other],
		["a direct session", straight],
	] as Array<[string, Place]>) {
		const o = await ask(
			p,
			CMD_TERMINAL_DATA,
			t1.id,
			[encBytes(2, text("x"))],
			`the terminal of link 1, from ${label}`,
		);
		report({ case: `input for the terminal of link 1, from ${label}`, answer: brief(o) });
	}
	const stolen = await ask(
		{ s: other.s, prefix: one.prefix },
		CMD_TERMINAL_DATA,
		t1.id,
		[encBytes(2, text("x"))],
		"link 1 from session b",
	);
	const reply = stolen.status === "timeout" ? null : stolen.reply;
	report({
		case: "input through link 1 itself, from another session",
		answer: brief(stolen),
		"request id in the answer":
			reply?.entries.some((e) => e.fullKey === 0xff0006) ?? null,
	});
	const before = t1.output.length;
	await pump(t1, 100);
	report({
		case: "the terminal of link 1 after that",
		state: t1.state,
		"new output": t1.output.slice(before),
	});
	for (const [, t] of all) await t.close();
}

// ── rights ──────────────────────────────────────────────────────────────
async function rights(report: Report): Promise<void> {
	const all = (
		(await target.rows("/user/group")).find((g) => g["name"] === "full")?.[
			"policy"
		] ?? ""
	)
		.split(",")
		.map((x) => x.replace("!", ""));
	const only = (...names: string[]) =>
		all.map((x) => (names.includes(x) ? x : `!${x}`)).join();
	// The agent's user has no telnet, the policy a terminal needs.
	await add(agent, "/user/group", { name: ME, policy: only("winbox", "romon") });
	await addUser(agent, ME, ME);
	const s = await open("agent user without telnet", agent, ME);
	const own = await openTerminal({ s, prefix: [] }, [
		password(),
		...size(100, 30),
		typed,
	]);
	report({
		case: "agent user with winbox and romon, a terminal on the agent",
		login: brief(own.outcome),
	});
	await add(target, "/user/group", { name: ME, policy: only("winbox") });
	await addUser(target, ME, ME);
	const attempt = async (relay: boolean, policies: string[]) => {
		await write(target, "POST", "/user/group/set", {
			numbers: ME,
			policy: only(...policies),
		});
		const set = (await target.rows("/user/group")).find((g) => g["name"] === ME);
		const inForce = (set?.["policy"] ?? "")
			.split(",")
			.filter((x) => !x.startsWith("!"));
		if (inForce.sort().join() !== [...policies].sort().join())
			throw new Error(`w5: the group has ${inForce}, not ${policies}`);
		const p = relay
			? await relayed("agent user without telnet", ME, s)
			: await direct("direct");
		const o = await openTerminal(p, [password(), ...size(100, 30), typed]);
		const row: Json = { login: brief(o.outcome)["status"], errno: brief(o.outcome)["errno"] };
		if (o.terminal) {
			const t = o.terminal;
			row["state"] = await t.readUntil((x) => x === "prompt" || x === "login", 3000);
			if (relay) {
				const rows = await activeRows(target);
				row["rows on the target"] = rows.map(
					({ when: _w, ".id": _i, ...r }) => r,
				);
			}
			if (t.state === "prompt") {
				const at = t.output.length;
				await t.type("/system/identity/print\r");
				await pump(t, 300);
				row["/system/identity/print"] = plainText(t.output.slice(at))
					.trim()
					.split("\r\n")
					.slice(1, -1);
			}
			await t.close();
		}
		if (relay) await endLinks();
		else {
			await p.s.close();
			sessions.splice(sessions.indexOf(p.s), 1);
		}
		return row;
	};
	// All 15 others were tried one at a time first: directly each was enough
	// beside winbox and telnet, through the agent only local.
	const base = ["winbox", "telnet"];
	for (const [label, policies] of [
		["only winbox and telnet", base],
		["only winbox, telnet and read", [...base, "read"]],
		["only winbox, telnet and local", [...base, "local"]],
		["all but local", all.filter((x) => x !== "local")],
		["all but telnet", all.filter((x) => x !== "telnet")],
		["all", all],
	] as Array<[string, string[]]>)
		for (const relay of [false, true])
			report({
				case: `${relay ? "relayed" : "direct"}, the target user has ${label}`,
				...(await attempt(relay, policies)),
			});
	report({
		case: "the target's log of these logins",
		messages: [
			...new Set(
				(await target.rows("/log"))
					.filter((r) => (r["message"] ?? "").includes(`user ${ME} `))
					.map((r) => `${r["topics"]}: ${r["message"]}`)
					.filter((m) => /logged in|login failure/.test(m)),
			),
		],
	});
}

// ── ends ────────────────────────────────────────────────────────────────
type Linked = Awaited<ReturnType<typeof relayed>>;
async function ends(report: Report): Promise<void> {
	await addUser(target);
	await addUser(agent);
	const removed = (m: Machine, row: string | undefined) =>
		write(m, "DELETE", `/user/active/${row}`).then(() => ({}));
	type Way = (l: Linked, t: Terminal, terminalRow: string) => Promise<Json>;
	const ways: Array<[string, Way]> = [
		[
			"terminal closed, as a request",
			async (l, t) => ({
				answer: brief(await ask(l, CMD_TERMINAL_CLOSE, t.id, [], "close")),
			}),
		],
		[
			"link removed by the client",
			async (l) => ({
				answer: brief(
					await l.s.request(
						linkPath(l.link, SESSIONS),
						REMOVEOBJ,
						[encU32(STD_ID, Number.parseInt(l.row.slice(1), 16))],
						{ timeoutMs: 1000, note: "remove own link" },
					),
				),
			}),
		],
		["the link's row removed on the target", (l) => removed(target, l.row)],
		[
			"the terminal's row removed on the target",
			(_l, _t, row) => removed(target, row),
		],
		[
			"the client's socket closed",
			async (l) => {
				await l.s.close();
				return {};
			},
		],
		[
			"the client's row removed on the agent",
			// The only one: each way closes its session.
			async () => {
				const rows = await activeRows(agent);
				if (rows.length !== 1) throw new Error(`w5: ${rows.length} rows`);
				return removed(agent, rows[0]?.[".id"]);
			},
		],
		[
			"RoMON off on the agent",
			async () => {
				await change(
					agent,
					"/tool/romon/set",
					{ enabled: "no" },
					{ enabled: "yes" },
				);
				return {};
			},
		],
	];
	const rows: Array<[Json, string]> = [];
	for (const [label, way] of ways) {
		const l = await relayed(label, ME, await open(label, agent, ME));
		const known = new Set((await activeRows(target)).map((r) => r[".id"]));
		const t = await ready(l);
		const added = (await activeRows(target)).filter((r) => !known.has(r[".id"]));
		const terminalRow = added[0]?.[".id"] ?? "";
		const marker = `${ME} ${RUN} ${label}`;
		await t.type(`:delay 3s; :log info "${marker}"\r`);
		await pump(t, 300);
		const [from, t0] = [records.length, now()];
		const result = await way(l, t, terminalRow);
		await pump(t, 700).catch(() => null);
		const left = async () =>
			(await activeRows(target)).flatMap((r) =>
				r[".id"] === l.row
					? ["link"]
					: r[".id"] === terminalRow
						? ["terminal"]
						: [],
			);
		const row: Json = {
			case: label,
			"new rows for the terminal": added.length,
			...result,
			"without a request id, to this session": records
				.slice(from)
				.filter(
					(r) =>
						r.direction === "rx" &&
						r.session === label &&
						entry(r, "0xff0006") === undefined,
				)
				.map((r) => ({
					ms: r.at - t0,
					from: r.path?.map((x) => (x === l.link ? "link" : x)),
					cmd: entry(r, "0xff0007"),
				})),
			state: t.state,
			session: l.s.error?.message ?? "open",
			"rows after 0.7 s": await left(),
		};
		if (!l.s.error && label !== "the client's socket closed")
			row["input after that"] = brief(
				await ask(l, CMD_TERMINAL_DATA, t.id, [], "after"),
			);
		await Bun.sleep(3200);
		row["rows after 4 s"] = await left();
		rows.push([row, marker]);
		console.error(label);
		await l.s.close();
		sessions.splice(sessions.indexOf(l.s), 1);
		await endLinks();
		await waitFor(async () => (await activeRows(agent)).length === 0, 3000);
	}
	const log = (await target.rows("/log")).map((r) => r["message"]);
	for (const [row, marker] of rows)
		report({ ...row, "the running command went on": log.includes(marker) });
}

// ── after ───────────────────────────────────────────────────────────────
/** Does a command go on when its terminal is closed? Ten at once, each way. */
async function after(report: Report): Promise<void> {
	await addUser(target);
	const COMMANDS: Array<[string, (marker: string) => string]> = [
		["a wait", (m) => `:delay 3s; :log info "${m}"\r`],
		[
			"a loop that prints",
			(m) =>
				`:for i from=1 to=30 do={:put $i; :delay 100ms}; :log info "${m}"\r`,
		],
	];
	for (const relay of [false, true])
		for (const [what, line] of COMMANDS)
			for (const how of ["closed", "link or session ended"]) {
				const label = `${relay ? "relayed" : "direct"}, ${what}, ${how}`;
				const p: Place = relay ? await relayed(label) : await direct(label);
				const all: Terminal[] = [];
				for (let i = 0; i < 10; i++) all.push(await ready(p));
				const marker = (i: number) => `${ME} ${RUN} ${label} ${i}.`;
				for (const [i, t] of all.entries()) await t.type(line(marker(i)));
				const t0 = now();
				while (now() - t0 < 500) for (const t of all) await pump(t, 5);
				if (how === "closed") for (const t of all) await t.close();
				else if (relay) await endLinks();
				else await p.s.close();
				await Bun.sleep(4500);
				const log = (await target.rows("/log")).map((r) => r["message"]);
				report({
					case: label,
					terminals: all.length,
					"commands that went on to their end": all.filter((_, i) =>
						log.includes(marker(i)),
					).length,
				});
				await endLinks();
				await p.s.close();
				sessions.splice(sessions.indexOf(p.s), 1);
			}
}

// ── limit ───────────────────────────────────────────────────────────────
async function limit(report: Report): Promise<void> {
	await addUser(target);
	const link = await relayed("a");
	const straight = await direct("direct");
	const relay: Terminal[] = [];
	for (let i = 0; i < 13; i++) relay.push(await ready(link));
	const plain: Terminal[] = [];
	for (;;) {
		const t = await start(straight, ME, 1500);
		if (t.state !== "prompt") {
			report({
				case: "13 through a link, then direct ones until one got no prompt",
				"direct with a prompt": plain.length,
				"the next one": t.state,
			});
			await t.close();
			break;
		}
		plain.push(t);
	}
	const last = await start(link, ME, 1500);
	report({ case: "one more through the link", state: last.state });
	await last.close();
	for (const t of plain) await t.close();
	while (relay.length < 25) relay.push(await ready(link));
	const next = async () => {
		const t = await start(straight, ME, 1500);
		await t.close();
		return t.state;
	};
	report({ case: "25 through the link, then a direct one", state: await next() });
	await link.s.close();
	await Bun.sleep(2000);
	report({
		case: "2 s after the client closed its session to the agent",
		"a direct one": await next(),
		"rows of the user, by via": Object.entries(
			Object.groupBy(await activeRows(target), (r) => r["via"] ?? ""),
		).map(([via, r]) => [via, r?.length]),
	});
	await write(target, "DELETE", `/user/active/${link.row}`);
	await Bun.sleep(300);
	report({ case: "after the link's row was removed", "a direct one": await next() });
}

// ── break ───────────────────────────────────────────────────────────────
/** The target's end of the link port goes off while a terminal prints. */
async function broken(report: Report): Promise<void> {
	await addUser(target);
	const port = (disabled: "yes" | "no") =>
		write(target, "POST", "/interface/set", { ".id": "ether2", disabled });
	// Also when the router took a request whose reply was lost.
	onRestore(async () => {
		const ether2 = (await target.rows("/interface")).find(
			(r) => r["name"] === "ether2",
		);
		if (ether2?.["disabled"] !== "false") await port("no");
	});
	for (const [every, seconds] of [
		[10, 2],
		[40, 2],
		[500, 2],
		[5, 8],
		[10, 8],
		[40, 8],
		[500, 8],
	] as Array<[number, number]>) {
		const label = `a line every ${every} ms, off for ${seconds} s`;
		const l = await relayed(label);
		const t = await ready(l);
		await pump(t, 100);
		const at = t.output.length;
		const n = Math.ceil(((seconds + 2) * 1000) / every);
		const marker = `${ME} ${RUN} ${every} ${seconds}`;
		await t.type(
			`:for i from=1 to=${n} do={:put "line $i of a long output"; :delay ${every}ms}; :log info "${marker}"\r`,
		);
		await pump(t, 1000);
		const logout = () =>
			records.find(
				(r) =>
					r.session === label &&
					r.direction === "rx" &&
					r.path?.[1] === l.link &&
					entry(r, "0xff0007") === 0xfe0014,
			);
		const before = counted(t, at)[0];
		await port("yes");
		const t0 = now();
		let onAt: number | null = null;
		let rowGone: number | null = null;
		let last = 0;
		let first: number | null = null;
		let look = t0;
		try {
			while (now() - t0 < (seconds + 3) * 1000) {
				if (onAt === null && now() - t0 >= seconds * 1000) {
					await port("no");
					onAt = now() - t0;
				}
				if ((await t.poll({ answerProbes: false })) > 0) {
					if (onAt === null) last = now() - t0;
					else first ??= now() - t0 - onAt;
					if (!logout()) await t.acknowledge();
				}
				if (rowGone === null && now() >= look) {
					look = now() + 100;
					if (!(await activeRows(target)).some((r) => r[".id"] === l.row))
						rowGone = now() - t0;
				}
				await Bun.sleep(5);
			}
		} finally {
			if (onAt === null) await port("no");
		}
		const heard = logout();
		await waitFor(
			async () => (await target.rows("/log")).some((r) => r["message"] === marker),
			2500,
			300,
		);
		report({
			case: label,
			"port on again after, ms": onAt,
			"last output before that, ms": last,
			"output again, ms after it": first,
			"logout at the client after, ms": heard ? heard.at - t0 : null,
			"link gone from the target after, ms": rowGone,
			"lines before, in the end, in order, printed": [
				before,
				...counted(t, at),
				n,
			],
			"the command went on to its end": (await target.rows("/log")).some(
				(r) => r["message"] === marker,
			),
		});
		await endLinks();
		await l.s.close();
		sessions.splice(sessions.indexOf(l.s), 1);
	}
}

// ── chunks ──────────────────────────────────────────────────────────────
/** One WinBox message as it was on the wire: the sizes of its chunks. */
type Wire = { bytes: number; chunks: number[]; emptyAfter: boolean };
/** Cuts a stream into messages by the length each one announces. */
class WireReader {
	readonly messages: Wire[] = [];
	private buf = Buffer.alloc(0);
	private open: { need: number; got: number; chunks: number[] } | null = null;
	/**
	 * Returns the whole chunks to pass on, without empty ones if `drop`. With
	 * `pair` a full last chunk waits for the empty one that our client sends
	 * after it, so the router cannot answer between the two.
	 */
	add(data: Buffer, { drop = false, pair = false } = {}): Buffer {
		this.buf = Buffer.concat([this.buf, data]);
		const passed: Buffer[] = [];
		for (;;) {
			const [len, tag] = [this.buf[0], this.buf[1]];
			if (len === undefined || tag === undefined || this.buf.length < 2 + len)
				return Buffer.concat(passed);
			const chunk = this.buf.subarray(0, 2 + len);
			const body = chunk.subarray(2);
			if (pair && len === 0xff && this.buf.length < 2 + len + 2) {
				const need = this.open?.need ?? 18 + body.readUInt16BE(0);
				if ((this.open?.got ?? 0) + len >= need) return Buffer.concat(passed);
			}
			this.buf = this.buf.subarray(2 + len);
			const last = this.messages.at(-1);
			if (!this.open && len === 0 && tag === 0xff && last) {
				if (drop) continue;
				last.emptyAfter = true;
				passed.push(chunk);
				continue;
			}
			passed.push(chunk);
			if (this.open ? tag !== 0xff : tag !== 0x06)
				throw new Error(`w5: tag ${tag} in the stream`);
			// The login's own messages have no length and are one short chunk.
			this.open ??= {
				need: len < 0xff ? len : 18 + body.readUInt16BE(0),
				got: 0,
				chunks: [],
			};
			this.open.got += len;
			this.open.chunks.push(len);
			if (this.open.got < this.open.need) continue;
			this.messages.push({
				bytes: this.open.got,
				chunks: this.open.chunks,
				emptyAfter: false,
			});
			this.open = null;
		}
	}
}

/**
 * A message of 3570 bytes is 14 full chunks. Looked at between the client and
 * the router, from the router and to it, there with and without an empty chunk
 * after it.
 */
async function chunks(report: Report): Promise<void> {
	await addUser(target);
	const strip = { on: false };
	const [down, up] = [new WireReader(), new WireReader()];
	const server = createServer((client) => {
		const router = connect({ host: "127.0.0.1", port: target.winbox });
		router.on("data", (d: Buffer) => {
			down.add(d);
			client.write(d);
		});
		client.on("data", (d: Buffer) => router.write(up.add(d, { drop: strip.on, pair: true })));
		for (const [a, b] of [
			[client, router],
			[router, client],
		] as const) {
			a.on("close", () => b.destroy());
			a.on("error", () => b.destroy());
		}
	});
	await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
	const { port } = server.address() as AddressInfo;
	try {
		const p = await direct("through the tap", ME, { ...target, winbox: port });
		const t = await ready(p);
		await pump(t, 100);
		const from = down.messages.length;
		// A count far too high stops the terminal after its next piece, the
		// echo. The line then waits as a whole, and comes in one message with
		// what was left of the echo.
		for (let n = 3010; n <= 3130; n += 8) {
			await t.type(
				`{:local s "x"; :while ([:len $s] < 4096) do={:set s ($s . $s)}; :delay 150ms; :put [:pick $s 0 ${n}]}\r`,
				t.received + 100_000,
			);
			await pump(t, 350, { acknowledge: false });
			await t.acknowledge();
			await pump(t, 100);
		}
		const seen = down.messages.slice(from);
		const full = seen.filter((m) => m.bytes % 255 === 0);
		report({
			case: "from the router, lines of 3010 to 3130 bytes",
			"messages over 3400 bytes, by size": Object.fromEntries(
				Object.entries(
					Object.groupBy(
						seen.filter((m) => m.bytes > 3400),
						(m) => m.bytes,
					),
				).map(([k, v]) => [k, v?.length]),
			),
			"of full chunks only": full.length,
			"an empty chunk after any": down.messages.some((m) => m.emptyAfter),
			"chunks of one": full[0]?.chunks ?? null,
			state: t.state,
			session: p.s.error?.message ?? "open",
		});
		for (const without of [false, true]) {
			strip.on = without;
			const answers: Json = {};
			// An id no terminal has: the answer shows that it was read whole.
			for (let n = 3440; n <= 3520; n += 4) {
				const sent = up.messages.length;
				const got = brief(
					await ask(
						p,
						CMD_TERMINAL_DATA,
						0xfffffff0,
						[encBytes(2, new Uint8Array(n))],
						"full chunks",
					),
				);
				if (up.messages.length !== sent + 1)
					throw new Error(`w5: ${up.messages.length - sent} messages for one`);
				const m = up.messages.at(-1);
				const key = `${m?.bytes} bytes, ${m?.emptyAfter ? "an empty chunk after it" : "nothing after it"}`;
				answers[key] = [
					...((answers[key] as unknown[] | undefined) ?? []),
					got["errno"] ?? got["status"],
				];
			}
			report({
				case: `to the router, ${without ? "without" : "with"} an empty chunk after full ones`,
				"answers by size": answers,
				session: p.s.error?.message ?? "open",
			});
		}
	} finally {
		server.close();
	}
}

// ── idle ────────────────────────────────────────────────────────────────
/**
 * The agent's sweep ends links whose target has sent nothing for 120 s (W4).
 * Goes on until the sweep after the one that ended the quiet terminal, so
 * whatever is left has met two.
 */
async function idle(report: Report): Promise<void> {
	await addUser(target);
	const every = 50;
	const tick = `:while (true) do={:delay ${every}s; :put "tick"}\r`;
	type Case = {
		label: string;
		l: Linked;
		t: Terminal;
		ended: number | null;
		heard: number | null;
	};
	const cases: Case[] = [];
	const T0 = now();
	const start1 = async (label: string, typedIn = "") => {
		const l = await relayed(label);
		const t = await ready(l);
		await pump(t, 100);
		if (typedIn) await t.type(typedIn);
		await pump(t, 100);
		cases.push({ label, l, t, ended: null, heard: null });
		return { l, t };
	};
	const quiet = "at its prompt, nothing sent";
	await start1(quiet);
	const acks = await start1("acknowledged every 50 s, no answer asked for");
	const asks = await start1("acknowledged every 50 s, as a request");
	await start1("printing every 50 s, nothing sent", tick);
	const gone1 = await start1("client gone, at its prompt");
	const gone2 = await start1("client gone, printing every 50 s", tick);
	await gone1.l.s.close();
	await gone2.l.s.close();
	const t0 = now();
	const answers: unknown[] = [];
	let next = t0 + every * 1000;
	let stop = t0 + 310_000;
	while (now() < stop) {
		if (now() >= next) {
			next += every * 1000;
			if (cases[1]?.ended === null) await acks.t.acknowledge();
			if (cases[2]?.ended === null)
				answers.push(
					brief(
						await ask(
							asks.l,
							CMD_TERMINAL_DATA,
							asks.t.id,
							[encU32(3, asks.t.received)],
							"acknowledge",
						),
					)["status"],
				);
		}
		const there = new Set((await activeRows(target)).map((r) => r[".id"]));
		for (const c of cases) {
			if (c.ended !== null || there.has(c.l.row)) continue;
			c.ended = now() - t0;
			if (c.label === quiet) stop = now() + 183_000;
			console.error(`${c.label}: ${c.ended} ms`);
		}
		await Bun.sleep(500);
	}
	const left = await activeRows(target);
	for (const c of cases) {
		c.heard =
			records.find(
				(r) =>
					r.session === c.label &&
					r.direction === "rx" &&
					entry(r, "0xff0007") === 0xfe0014 &&
					r.path?.[1] === c.l.link,
			)?.at ?? null;
		const before = c.t.output.length;
		if (!c.l.s.error && !c.label.startsWith("client gone"))
			await pump(c.t, 50).catch(() => null);
		report({
			case: c.label,
			"link gone after, s": c.ended === null ? null : Math.round(c.ended / 1000),
			"logout heard after, s":
				c.heard === null ? null : Math.round((c.heard - t0) / 1000),
			"output meanwhile": plainText(c.t.output.slice(before)),
			state: c.t.state,
			"last input": c.label.startsWith("client gone")
				? null
				: brief(await ask(c.l, CMD_TERMINAL_DATA, c.t.id, [], "in the end")),
		});
	}
	report({
		case: "in the end",
		"s watched": Math.round((now() - t0) / 1000),
		"s to set up": Math.round((t0 - T0) / 1000),
		"answers to the requests": answers,
		"rows left": left.map((r) => [
			r["via"],
			cases.find((c) => c.l.row === r[".id"])?.label ?? "a terminal",
		]),
	});
}

const PARTS: Record<string, Pick<Part, "commands" | "body">> = {
	same: { body: same, commands: [] },
	flow: { body: flow, commands: [] },
	flood: { body: flood, commands: [] },
	held: { body: held, commands: [] },
	stop: { body: stop, commands: [] },
	ids: { body: ids, commands: [] },
	rights: {
		body: rights,
		commands: [
			"/user/group/add name=w5-rights policy=winbox,romon,!telnet",
			"/user/group/set numbers=w5-rights policy=winbox,telnet,!read",
		],
	},
	ends: { body: ends, commands: ["/tool/romon/set enabled=no"] },
	after: { body: after, commands: [] },
	limit: { body: limit, commands: [] },
	break: {
		body: broken,
		commands: ["/interface/set numbers=ether2 disabled=yes"],
	},
	chunks: { body: chunks, commands: [] },
	idle: { body: idle, commands: [] },
};
const part = PARTS[name];
if (!part) throw new Error(`usage: w5.ts ${Object.keys(PARTS).join("|")}`);

const ours = (r: Record<string, string>) => r["name"]?.startsWith(ME) ?? false;
/** Closing the client's session leaves its links on the target. */
async function endLinks(): Promise<void> {
	for (const r of (await target.rows("/user/active")).filter(
		(r) => ours(r) && r["by-romon"] !== undefined && r["via"] === "winbox",
	))
		await write(target, "DELETE", `/user/active/${r[".id"]}`);
}
/** The rows of this part, and nobody else's; none before, none after. */
async function snapshot(): Promise<Json> {
	const count = async (m: Machine, path: string) =>
		(await m.rows(path)).filter(ours).length;
	const sessionsNow = async () => [
		await count(agent, "/user/active"),
		await count(target, "/user/active"),
	];
	// A closed session's row can stay for a moment.
	await waitFor(async () => (await sessionsNow()).join() === "0,0", 5000, 200);
	const ether2 = (await target.rows("/interface")).find(
		(r) => r["name"] === "ether2",
	);
	const of = async (path: string) => [
		await count(agent, path),
		await count(target, path),
	];
	const romon = async (m: Machine) =>
		((await m.rest.rest("GET", "/tool/romon")) as Json)["enabled"];
	return {
		users: await of("/user"),
		groups: await of("/user/group"),
		sessions: await sessionsNow(),
		romon: [await romon(agent), await romon(target)],
		"link port disabled": ether2?.["disabled"],
	};
}
// The full transcript stays out of the repo.
const transcripts = join(LAB_DIR, "transcripts/w5");
mkdirSync(transcripts, { recursive: true });
await runPart({
	dir: import.meta.dir,
	leg: "w5",
	name,
	transcripts,
	snapshot,
	body: async (report) => {
		try {
			await part.body(report);
		} finally {
			// Before the users go, which would end the sessions in their own way.
			await Promise.all(sessions.map((s) => s.close()));
			await endLinks();
		}
	},
	commands: [
		"/user/add name=w5-any group=full password=PLACEHOLDER",
		"/user/active/remove numbers=*10",
		...part.commands,
	],
});
process.exit(0);
