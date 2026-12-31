// cspell:ignore MMM
/**
 * T1: the WinBox terminal on a direct session (#25). One part per run:
 *
 *   bun t1.ts login      what each login field does, one left out at a time
 *   bun t1.ts policy     which policies a terminal needs
 *   bun t1.ts data       the data messages, and input the shell does not read
 *   bun t1.ts flow       when output stops and starts again
 *   bun t1.ts close      each way a terminal ends
 *   bun t1.ts sessions   several terminals at once
 *   bun t1.ts limit      how many
 *   bun t1.ts turnover   when a place is free again
 *   bun t1.ts running    a command whose terminal is closed
 *   bun t1.ts resize     a new size for an open terminal
 *   bun t1.ts prompts    what a client meets instead of a command prompt
 *   bun t1.ts kinds      connection types other than a local login
 *
 * Failed logins are printed on every terminal of a router, so the parts that
 * make some use the agent and those that count bytes the target. Parts on
 * different routers can run at the same time, `flow` and `limit` alone. Two on
 * one router share its terminal ids.
 * Nothing is ever typed at a password prompt but Ctrl-C.
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
	decodeM2,
	type EncEntry,
	encBytes,
	encMsg,
	encodeM2,
	encStr,
	encU32,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { CMD_GET } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { inFlight } from "../../harness/cleanup.ts";
import { LAB_DIR, labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import {
	add,
	agent,
	brief,
	type Json,
	type Machine,
	now,
	open,
	type Part,
	records,
	runPart,
	sessions,
	target,
	waitFor,
	write,
} from "../../harness/leg.ts";
import { AgentSession } from "../../harness/relay.ts";
import {
	CMD_TERMINAL_CLOSE,
	CMD_TERMINAL_DATA,
	CMD_TERMINAL_RESIZE,
	plainText,
	TERMINAL,
	Terminal,
} from "../../harness/terminal.ts";

const STD_ID = 0xfe0001;
type Report = (row: Json) => void;
const name = process.argv[2] ?? "";
/** Every row of a part has this name, so parts can run side by side. */
const ME = `t1-${name}`;
/** In log lines, which stay on the router after the part. */
const RUN = Date.now().toString(36);

const addUser = (m: Machine, user: string, group = "full") =>
	add(m, "/user", { name: user, group, password: labSecret(user) });
const activeRows = async (m: Machine, user = ME) =>
	(await m.rows("/user/active")).filter((r) => r["name"] === user);

const size = (columns: number, rows: number) => [
	encU32(5, columns),
	encU32(6, rows),
];
const typed = (type = "vt102") => encStr(7, type);
const password = () => encStr(1, labSecret(ME));

/** Take output for `ms`, acknowledging all of it unless told not to. */
async function pump(
	t: Terminal,
	ms: number,
	o: { acknowledge?: boolean; answerProbes?: boolean } = {},
): Promise<Array<[ms: number, bytes: number]>> {
	const chunks: Array<[number, number]> = [];
	const t0 = performance.now();
	while (performance.now() - t0 < ms) {
		const n = await t.poll({ answerProbes: o.answerProbes ?? false });
		if (n > 0) {
			chunks.push([Math.round(performance.now() - t0), n]);
			if ((o.acknowledge ?? true) && t.state !== "closed")
				await t.acknowledge();
		}
		await Bun.sleep(5);
	}
	return chunks;
}
const sum = (chunks: Array<[number, number]>) =>
	chunks.reduce((n, [, bytes]) => n + bytes, 0);
async function openTerminal(
	s: AgentSession,
	fields: EncEntry[],
	screen: { columns: number; rows: number } = { columns: 100, rows: 30 },
) {
	return Terminal.open(s, { pass: "", ...screen, fields });
}
/** A terminal at its prompt, with everything acknowledged. */
async function ready(s: AgentSession, columns = 100, rows = 30) {
	const { terminal: t, outcome } = await openTerminal(
		s,
		[password(), ...size(columns, rows), typed()],
		{ columns, rows },
	);
	if (!t) throw new Error(`t1: no terminal, ${JSON.stringify(brief(outcome))}`);
	const state = await t.readUntil((x) => x === "prompt", 5000);
	if (state !== "prompt") throw new Error(`t1: ${state} instead of a prompt`);
	return t;
}
const lastLine = (t: Terminal) =>
	plainText(t.output).split(/[\r\n]/).at(-1) ?? "";
/** Columns in force: where the line editor breaks a line longer than any. */
async function columnsOf(t: Terminal): Promise<number | null> {
	await pump(t, 50);
	const [prompt, at] = [lastLine(t).length, t.output.length];
	await t.type("a".repeat(400));
	await pump(t, 300);
	const line = /^a+(?=\r\n)/.exec(t.output.slice(at))?.[0];
	await t.type("\x03");
	await pump(t, 100);
	return line === undefined ? null : prompt + line.length;
}
/** Send as a request, whatever a client would do, to see the answer. */
const ask = (
	s: AgentSession,
	cmd: number,
	id: number | null,
	fields: EncEntry[],
	note: string,
) =>
	s.request(
		[TERMINAL],
		cmd,
		[...(id === null ? [] : [encU32(STD_ID, id)]), ...fields],
		{ note, timeoutMs: 1500 },
	);
/** Messages of the terminal service in the transcript, from record `from` on. */
const messagesFrom = (from: number, direction: "tx" | "rx") =>
	records
		.slice(from)
		.filter((r) => r.direction === direction && r.path?.at(-1) === TERMINAL);
const keysOf = (r: (typeof records)[number]) =>
	r.decode.ok
		? (r.decode.entries as Array<{ key: string; tcode: string }>).map(
				(e) => `${e.key} ${e.tcode}`,
			)
		: [];

// ── login ───────────────────────────────────────────────────────────────
async function login(report: Report): Promise<void> {
	const other = `${ME}-other`;
	await addUser(agent, ME);
	await addUser(agent, other);
	const [p, c, r, t, k] = [
		password(),
		...size(100, 30),
		typed(),
		encU32(8, 0),
	] as [EncEntry, EncEntry, EncEntry, EncEntry, EncEntry];
	const cases: Array<[string, EncEntry[], string?]> = [
		["keys 1, 5, 6, 7 and 8", [p, c, r, t, k]],
		["without 8", [p, c, r, t]],
		["without 7", [p, c, r, k]],
		["without 5", [p, r, t, k]],
		["without 6", [p, c, t, k]],
		["without 5 and 6", [p, t, k]],
		[
			"tik4net's: 1, type at 2, columns at 3, rows at 4",
			[p, encStr(2, "vt102"), encU32(3, 100), encU32(4, 30)],
		],
		[
			"with 11, a message, as the bootstrap notes have it",
			[p, c, r, t, k, encMsg(11, decodeM2(encodeM2([encU32(1, 0)])))],
		],
		["WinBox login name with +c", [p, c, r, t, k], `${ME}+c`],
		["WinBox login name with +c, without 5 and 6", [p, t, k], `${ME}+c`],
		["WinBox login name with +ct30h100w, without 5 and 6", [p, t, k], `${ME}+ct30h100w`],
		["WinBox login name with +ct30h100w, 80 by 25 in 5 and 6", [p, ...size(80, 25), t, k], `${ME}+ct30h100w`],
		["key 10 names the same user with +c", [p, c, r, t, k, encStr(10, `${ME}+c`)]],
		[
			"key 10 names another user, key 1 its password",
			[encStr(1, labSecret(other)), c, r, t, k, encStr(10, other)],
		],
		["without 1", [c, r, t, k]],
		["1 is wrong", [encStr(1, "not-the-password"), c, r, t, k]],
		["no fields", []],
	];
	for (const [label, fields, user] of cases) {
		const s = await open(label, agent, user ?? ME);
		const { terminal, outcome } = await openTerminal(s, fields);
		const row: Json = { case: label, login: brief(outcome) };
		if (terminal) {
			const t0 = performance.now();
			const chunks: Array<[number, number]> = [];
			while (performance.now() - t0 < 2500) {
				const n = await terminal.poll();
				if (n > 0) {
					chunks.push([Math.round(performance.now() - t0), n]);
					await terminal.acknowledge();
				}
				if (["prompt", "login"].includes(terminal.state)) break;
				await Bun.sleep(5);
			}
			const { output, state } = terminal;
			Object.assign(row, {
				state,
				"reads until then": chunks.length,
				"ms until then": chunks.at(-1)?.[0] ?? null,
				"cursor questions": output.split("\x1b[6n").length - 1,
				// biome-ignore lint/suspicious/noControlCharactersInRegex: color codes
				colored: /\x1b\[3\dm/.test(output),
				"new lines before the banner": output
					.slice(0, output.indexOf("MMM"))
					.split("\n").length - 1,
				columns: state === "prompt" ? await columnsOf(terminal) : null,
				"user in the prompt": /\[(.+)@/.exec(lastLine(terminal))?.[1] ?? null,
				...(state === "prompt" ? {} : { output }),
			});
			await terminal.close();
		}
		report(row);
		await s.close();
		sessions.splice(sessions.indexOf(s), 1);
	}
}

// ── policy ──────────────────────────────────────────────────────────────
async function policy(report: Report): Promise<void> {
	const all = (
		(await agent.rows("/user/group")).find((g) => g["name"] === "full")?.[
			"policy"
		] ?? ""
	)
		.split(",")
		.map((x) => x.replace("!", ""));
	await add(agent, "/user/group", { name: ME, policy: "read,winbox" });
	await addUser(agent, ME, ME);
	const fields = [password(), ...size(100, 30), typed()];
	const attempt = async (label: string, policies: string[]) => {
		await write(agent, "POST", "/user/group/set", {
			numbers: ME,
			policy: all.map((x) => (policies.includes(x) ? x : `!${x}`)).join(),
		});
		const set = (await agent.rows("/user/group")).find((g) => g["name"] === ME);
		const inForce = (set?.["policy"] ?? "")
			.split(",")
			.filter((x) => !x.startsWith("!"));
		if (inForce.sort().join() !== [...policies].sort().join())
			throw new Error(`t1: the group has ${inForce}, not ${policies}`);
		const row: Json = { case: label };
		let s: AgentSession;
		try {
			s = await open(label, agent, ME, 4000);
		} catch (e) {
			row["WinBox login"] = (e as Error).message.split("\n")[0];
			report(row);
			return;
		}
		try {
			const local = await openTerminal(s, fields);
			row["local login"] = brief(local.outcome);
			if (local.terminal) {
				row["state"] = await local.terminal.readUntil(
					(x) => x === "prompt" || x === "login",
					3000,
				);
				if (row["state"] !== "prompt") row["output"] = local.terminal.output;
				await local.terminal.close();
			}
			const telnet = await openTerminal(s, [
				...size(80, 25),
				encU32(8, 1),
				encStr(9, "127.0.0.1"),
			]);
			row["telnet, type 1"] = brief(telnet.outcome);
			await telnet.terminal?.close();
		} finally {
			await s.close();
			sessions.splice(sessions.indexOf(s), 1);
		}
		report(row);
	};
	await attempt("all", all);
	for (const p of all) await attempt(`all but ${p}`, all.filter((x) => x !== p));
	await attempt("winbox only", ["winbox"]);
	await attempt("winbox and local", ["winbox", "local"]);
	await attempt("winbox and test", ["winbox", "test"]);
}

// ── data ────────────────────────────────────────────────────────────────
async function data(report: Report): Promise<void> {
	await addUser(target, ME);
	const s = await open("a", target, ME);
	let from = records.length;
	const opened = await openTerminal(s, [password(), ...size(100, 30), typed()]);
	const t = opened.terminal;
	if (!t) throw new Error("t1: no terminal");
	// Nothing is sent before the first output: is a ready signal needed?
	const first = await pump(t, 700, { acknowledge: false });
	report({
		case: "first output with nothing sent after the login",
		chunks: first,
		state: t.state,
		"keys of the router's message": keysOf(
			messagesFrom(from, "rx").at(-1) as (typeof records)[number],
		),
	});
	await t.acknowledge();

	const line = async (label: string, fields: EncEntry[]) => {
		const at = t.output.length;
		const o = await ask(s, CMD_TERMINAL_DATA, t.id, fields, label);
		await pump(t, 250);
		const text = plainText(t.output.slice(at));
		report({
			case: label,
			answer: brief(o),
			"keys of the answer":
				o.status === "timeout"
					? null
					: o.reply.entries.map((e) => `0x${e.fullKey.toString(16)}`),
			"it ran": text.includes("ran 42"),
		});
		await t.type("\x03");
		await pump(t, 100);
	};
	const run = ':put ("ran " . (40+2))\r';
	const bytes = (x: string) => new TextEncoder().encode(x);
	const count = () => encU32(3, t.received);
	await line("raw input with the count", [encBytes(2, bytes(run)), count()]);
	await line("raw input without key 3", [encBytes(2, bytes(run))]);
	await line("input as a string", [encStr(2, run), count()]);

	// The size of a message, with everything acknowledged at once.
	await t.type(':for i from=1 to=1500 do={:put "line $i of a long output"}\r');
	const chunks = await pump(t, 1500);
	report({
		case: "a long output, all acknowledged",
		bytes: sum(chunks),
		reads: chunks.length,
		state: t.state,
	});
	const sizes = messagesFrom(from, "rx").map((r) => {
		const v = r.decode.ok
			? (r.decode.entries as Array<{ key: string; value: unknown }>).find(
					(e) => e.key === "0x000002",
				)?.value
			: undefined;
		return byteLength(v);
	});
	report({ case: "bytes in one message", largest: Math.max(...sizes) });
	await t.close();

	// More input than the shell reads, in pieces of 32 KB.
	// A shell whose output is held back stops reading too; with `:delay` it
	// went on and took 400 KB.
	const p = await ready(s);
	await p.type(':for i from=1 to=3000 do={:put "line $i of a long output"}\r');
	const held = p.received;
	await pump(p, 400, { acknowledge: false });
	const at = p.output.length;
	from = records.length;
	let sent = 0;
	while (sent < 400_000 && p.state !== "closed") {
		await p.type("b".repeat(32_768), held);
		sent += 32_768;
		await pump(p, 60, { acknowledge: false });
		if (p.output.includes("overflow")) break;
	}
	await pump(p, 700, { acknowledge: false });
	// The transcript keeps the length of these messages only.
	for (const r of records.slice(from))
		if (r.direction === "tx" && r.decode.ok)
			for (const e of r.decode.entries as Array<{ key: string; value: unknown }>)
				if (e.key === "0x000002" && byteLength(e.value) > 1000)
					e.value = `<${byteLength(e.value)} bytes of "b">`;
	report({
		case: "input nobody reads",
		"bytes sent": sent,
		output: plainText(p.output.slice(at)).slice(-60),
		"from the terminal service": messagesFrom(from, "rx").map(keysOf),
		state: p.state,
		"active rows": (await activeRows(target)).length,
	});
}
/** Bytes in a transcript value, `hex:` and two digits for each. */
const byteLength = (v: unknown) =>
	typeof v === "string" && v.startsWith("hex:") ? (v.length - 4) / 2 : 0;

// ── flow ────────────────────────────────────────────────────────────────
async function flow(report: Report): Promise<void> {
	await addUser(target, ME);
	const s = await open("a", target, ME);
	const run = async (lines: number) => {
		const t = await ready(s);
		await pump(t, 100);
		await t.type(`:for i from=1 to=${lines} do={:put "line $i of a long output"}\r`);
		return t;
	};
	/** Output that comes with nothing but `count` sent, and where that leaves it. */
	const step = async (t: Terminal, label: string, count: number | null) => {
		const before = t.received;
		if (count !== null) await t.acknowledge(count);
		const chunks = await pump(t, 350, { acknowledge: false });
		const acknowledged = count ?? acked;
		acked = acknowledged;
		report({
			case: label,
			acknowledged,
			"received before": before,
			"not acknowledged before": before - acknowledged,
			"came then": chunks.map(([, n]) => n),
			"not acknowledged after": t.received - acknowledged,
		});
	};
	let t = await run(2500);
	let acked = t.received;
	await step(t, "nothing sent", null);
	await step(t, "still nothing", null);
	await step(t, "8193 left", t.received - 8193);
	await step(t, "8192 left", t.received - 8192);
	await step(t, "all", t.received);
	await step(t, "one too many", t.received + 1);
	await step(t, "a million too many", t.received + 1_000_000);
	await step(t, "all, after that", t.received);
	await step(t, "count of zero", 0);
	await step(t, "all, after zero", t.received);
	// Without key 3 the last count stays, so output stays stopped.
	const at = t.received;
	const answer = brief(
		await ask(s, CMD_TERMINAL_DATA, t.id, [], "no key 3"),
	);
	const came = await pump(t, 350, { acknowledge: false });
	report({
		case: "a data message without key 3",
		answer,
		"not acknowledged before": at - acked,
		"came then": came.map(([, n]) => n),
	});
	await step(t, "all, after that one", t.received);
	await t.close();

	// Too high a count sent while the shell is quiet, then a long output.
	for (const ahead of [100, 100_000]) {
		t = await ready(s);
		await pump(t, 100);
		const base = t.received;
		await t.acknowledge(base + ahead);
		await t.type(
			':for i from=1 to=1500 do={:put "line $i of a long output"}\r',
			base + ahead,
		);
		const chunks = await pump(t, 600, { acknowledge: false });
		report({
			case: `${ahead} too many while quiet, then a long output`,
			"came then": chunks.map(([, n]) => n),
			"not acknowledged after": t.received - base - ahead,
		});
		await t.close();
	}

	// What a client does: acknowledge after every read, to the end.
	t = await run(1500);
	const t0 = performance.now();
	const before = t.received;
	while (!t.output.includes("line 1500 of") && performance.now() - t0 < 10_000)
		await pump(t, 20);
	const ms = Math.round(performance.now() - t0);
	await pump(t, 200);
	const lines = [...t.output.matchAll(/line (\d+) of a long output\r\n/g)];
	report({
		case: "acknowledged after every read",
		state: t.state,
		"lines, and all in order": [
			lines.length,
			lines.every((m, i) => Number(m[1]) === i + 1),
		],
		bytes: t.received - before,
		"ms until the end of the 20 ms batch with line 1500": ms,
	});
	await t.close();
}

// ── close ───────────────────────────────────────────────────────────────
async function close(report: Report): Promise<void> {
	await addUser(target, ME);
	const ids = async () => (await activeRows(target)).map((r) => r[".id"] ?? "");
	type Way = (s: AgentSession, t: Terminal, own: string[]) => Promise<Json>;
	const removeRow = (row: string | undefined) =>
		write(target, "DELETE", `/user/active/${row}`).then(
			() => ({}),
			(e) => ({ error: String(e).slice(0, 200) }),
		);
	/** The command goes on, or not, when its terminal has gone. */
	const ways: Array<[string, boolean, Way]> = [
		[
			"close, as a request",
			true,
			async (s, t) => ({
				answer: brief(await ask(s, CMD_TERMINAL_CLOSE, t.id, [], "close")),
				"closed again": brief(
					await ask(s, CMD_TERMINAL_CLOSE, t.id, [], "close again"),
				),
			}),
		],
		["close, no answer asked for", true, async (_s, t) => (await t.close(), {})],
		["/quit", false, async (_s, t) => (await t.type("/quit\r"), {})],
		["Ctrl-D", false, async (_s, t) => (await t.type("\x04"), {})],
		["the terminal's row removed", true, async (_s, _t, own) => removeRow(own[1])],
		["the session's row removed", true, async (_s, _t, own) => removeRow(own[0])],
		["the client's socket closed", true, async (s) => (await s.close(), {})],
	];
	const markers: Array<[Json, string | null]> = [];
	for (const [label, busy, way] of ways) {
		const known = new Set(await ids());
		const added = async () => (await ids()).filter((x) => !known.has(x));
		const s = await open(label, target, ME);
		await waitFor(async () => (await added()).length === 1, 2000);
		const alone = await added();
		const t = await ready(s);
		await waitFor(async () => (await added()).length === 2, 2000);
		const own = [...alone, ...(await added()).filter((x) => !alone.includes(x))];
		const marker = `${ME} ${RUN} ${label}`;
		if (busy) {
			await t.type(`:delay 3s; :log info "${marker}"\r`);
			await pump(t, 300);
		}
		const [from, at, t0] = [records.length, t.output.length, now()];
		const result = await way(s, t, own);
		await pump(t, 800).catch(() => null);
		const row: Json = {
			case: label,
			"active rows, session alone": alone.length,
			"with a terminal": own.length,
			...result,
			"from the terminal service": messagesFrom(from, "rx")
				.filter((r) => !JSON.stringify(r.decode).includes('"0xff0006"'))
				.map((r) => ({ ms: r.at - t0, keys: keysOf(r) })),
			"last output": plainText(t.output.slice(at)).trim().slice(-120),
			state: t.state,
			"session after 0.8 s": await s
				.request([24, 1], CMD_GET, [], { timeoutMs: 1500 })
				.then((o) => o.status as string, (e) => (e as Error).message),
			"rows left": (await added()).map((x) =>
				x === own[0] ? "session" : "terminal",
			),
		};
		markers.push([row, busy ? marker : null]);
	}
	await Bun.sleep(3500);
	const log = (await target.rows("/log")).map((r) => r["message"]);
	for (const [row, marker] of markers) {
		if (marker) row["the running command went on"] = log.includes(marker);
		report(row);
	}
}

// ── sessions ────────────────────────────────────────────────────────────
async function several(report: Report): Promise<void> {
	await addUser(target, ME);
	const [a, b] = [await open("a", target, ME), await open("b", target, ME)];
	const terminals = [await ready(a), await ready(a), await ready(b)];
	const at = terminals.map((t) => t.output.length);
	const from = records.length;
	// All three print at the same time.
	await Promise.all(
		terminals.map((t, i) =>
			t.type(`:for i from=1 to=40 do={:put "terminal ${i} "; :delay 5ms}\r`),
		),
	);
	await Promise.all(terminals.map((t) => pump(t, 1500)));
	const order = messagesFrom(from, "rx")
		.filter((r) => r.session === "a")
		.map((r) => value(r, "0xfe0001"));
	report({
		case: "three terminals, two of them on one connection",
		ids: terminals.map((t) => t.id),
		"each has only its own output": terminals.map((t, i) => {
			const text = plainText(t.output.slice(at[i])).split("\r\n").slice(1);
			const seen = new Set(text.flatMap((l) => /^terminal \d/.exec(l) ?? []));
			return [...seen].join() === `terminal ${i}`;
		}),
		"changes of id on one connection": order.filter(
			(x, i) => i > 0 && x !== order[i - 1],
		).length,
	});
	const [mine, , theirs] = terminals as [Terminal, Terminal, Terminal];
	const foreign = async (label: string, cmd: number, fields: EncEntry[]) =>
		report({
			case: label,
			answer: brief(await ask(b, cmd, mine.id, fields, label)),
			"the terminal": (await pump(mine, 100), mine.state),
		});
	const x = new TextEncoder().encode("x");
	await foreign("input from another connection", CMD_TERMINAL_DATA, [
		encBytes(2, x),
	]);
	await foreign("resize from another connection", CMD_TERMINAL_RESIZE, size(50, 20));
	await foreign("close from another connection", CMD_TERMINAL_CLOSE, []);
	const again = brief(
		await ask(b, CMD_TERMINAL_DATA, 0xffff, [], "an id nobody has"),
	);
	report({ case: "an id nobody has", answer: again });
	report({
		case: "a command nobody has",
		answer: brief(await ask(b, 0x0a0069, theirs.id, [], "0x0a0069")),
	});
	for (const t of terminals) await t.close();
	await Bun.sleep(300);

}

// ── limit ───────────────────────────────────────────────────────────────
/** Terminals until some get no prompt, and what lets those go on. */
async function limit(report: Report): Promise<void> {
	const other = `${ME}-other`;
	await addUser(target, ME);
	await addUser(target, other);
	const [a, b] = [await open("a", target, ME), await open("b", target, other)];
	const start = async (s: AgentSession, user: string) => {
		const { terminal: t, outcome } = await openTerminal(s, [
			encStr(1, labSecret(user)),
			...size(100, 30),
			typed(),
		]);
		if (!t) throw new Error(`t1: ${JSON.stringify(brief(outcome))}`);
		await t.readUntil((x) => x === "prompt", 1500);
		return t;
	};
	const vias = async () => {
		const rows = await target.rows("/user/active");
		return Object.fromEntries(
			["winbox", "console"].map((v) => [
				v,
				rows.filter((r) => r["via"] === v).length,
			]),
		);
	};
	const working: Terminal[] = [];
	const waiting: Terminal[] = [];
	while (waiting.length === 0 && working.length < 60) {
		const t = await start(a, ME);
		(t.state === "prompt" ? working : waiting).push(t);
	}
	waiting.push(await start(b, other));
	const look = (t: Terminal) => ({
		state: t.state,
		output: plainText(t.output).trim().slice(-200),
	});
	report({
		case: "opened until one got no prompt in 1.5 s, one more by another user",
		"with a prompt": working.length,
		"the others": waiting.map(look),
		"active rows": await vias(),
	});
	let direct = "open";
	try {
		await (await open("one more", target, ME, 4000)).close();
	} catch (e) {
		direct = (e as Error).message.split("\n")[0] ?? "";
	}
	report({ case: "one more WinBox login meanwhile", direct });
	for (const n of [1, 2]) {
		await working.pop()?.close();
		await Promise.all(waiting.map((t) => pump(t, 1500)));
		report({ case: `${n} closed`, "the others": waiting.map((t) => t.state) });
	}
	// Those at `Login:` hold places of their own: 23 and 2 are 25 again.
	const fresh = await start(a, ME);
	report({
		case: "a new one, with 23 at a prompt and 2 at `Login:`",
		state: fresh.state,
	});
	for (const t of [...waiting, fresh]) await t.close();
	const after = [await start(a, ME), await start(b, other), await start(a, ME)];
	report({
		case: "three new ones, with 23 at a prompt and none at `Login:`",
		states: after.map((t) => t.state),
	});
	for (const t of [...working, ...after]) await t.close();
}

// ── turnover ────────────────────────────────────────────────────────────
/** Is the limit on terminals open, or on terminals opened lately? */
async function turnover(report: Report): Promise<void> {
	await addUser(target, ME);
	const s = await open("a", target, ME);
	const start = async () => {
		const { terminal: t } = await openTerminal(s, [
			password(),
			...size(100, 30),
			typed(),
		]);
		if (!t) throw new Error("t1: no terminal");
		await t.readUntil((x) => x === "prompt", 1500);
		return t;
	};
	const rows = async () => (await activeRows(target)).length - 1;
	const quit = async (t: Terminal) => {
		await t.type("/quit\r");
		await t.readUntil((x) => x === "closed", 1500);
	};
	const ways: Array<[string, (t: Terminal) => Promise<unknown>]> = [
		["/quit", quit],
		["close", (t) => ask(s, CMD_TERMINAL_CLOSE, t.id, [], "close")],
	];
	/** Seconds until a new terminal gets a prompt again. */
	const recovery = async () => {
		const t0 = performance.now();
		const tries: Array<[number, string, number]> = [];
		while (performance.now() - t0 < 90_000) {
			const t = await start();
			const at = Math.round((performance.now() - t0) / 100) / 10;
			tries.push([at, t.state, await rows()]);
			const { state } = t;
			await t.close();
			if (state === "prompt") break;
			await Bun.sleep(1000);
		}
		return { "seconds, state, active rows": [tries[0], tries.at(-1)], tries: tries.length };
	};
	for (const [label, end] of ways) {
		// One at a time, so never more than one is open.
		let n = 0;
		for (; n < 60; n++) {
			const t = await start();
			const { state } = t;
			await (state === "prompt" ? end(t) : t.close());
			if (state !== "prompt") break;
		}
		report({
			case: `one at a time, each ended by ${label}`,
			"with a prompt": n,
			"active rows": await rows(),
			"then a new one": await recovery(),
		});
		// As many as go, then all ended at once.
		const all: Terminal[] = [];
		for (;;) {
			const t = await start();
			if (t.state !== "prompt") {
				await t.close();
				break;
			}
			all.push(t);
		}
		await Promise.all(all.map(end));
		report({
			case: `all open at once, then all ended by ${label}`,
			"with a prompt": all.length,
			"then a new one": await recovery(),
		});
	}
}

// ── running ─────────────────────────────────────────────────────────────
/** Does a command go on when its terminal is closed? Six times each way, all at once. */
async function running(report: Report): Promise<void> {
	await addUser(target, ME);
	const s = await open("a", target, ME);
	const ways: Array<[string, (t: Terminal) => Promise<unknown>]> = [
		[
			"request",
			async (t) => {
				const o = await ask(s, CMD_TERMINAL_CLOSE, t.id, [], "close");
				if (o.status !== "ok")
					throw new Error(`t1: close got ${JSON.stringify(brief(o))}`);
			},
		],
		["push", (t) => t.close()],
		[
			"push after Ctrl-C and a prompt",
			async (t) => {
				if ((await t.interrupt(1500)) !== "prompt")
					throw new Error("t1: no prompt after Ctrl-C");
				await t.close();
			},
		],
	];
	for (const ms of [50, 400]) {
		// In turn, so that no way is always first.
		const probes = [1, 2, 3, 4, 5, 6].flatMap((i) =>
			ways.map((_, w) => ways[(w + i) % ways.length]).flatMap((way) =>
				way ? [{ label: way[0], end: way[1], i }] : [],
			),
		);
		const all = await inFlight(
			probes,
			probes.length,
			async ({ label, end, i }) => {
					const t = await ready(s);
					const marker = `${ME} ${RUN} ${ms} ${label} ${i}`;
					await t.type(`:delay 2s; :log info "${marker}"\r`);
					await pump(t, ms);
					await end(t);
					return { label, marker };
			},
		);
		await Bun.sleep(3000);
		const log = (await target.rows("/log")).map((r) => r["message"]);
		for (const [label] of ways)
			report({
				case: `closed by ${label}, ${ms} ms after the command was typed`,
				"went on": all.filter((x) => x.label === label && log.includes(x.marker))
					.length,
				of: 6,
			});
	}
}
const value = (r: (typeof records)[number], key: string) =>
	r.decode.ok
		? (r.decode.entries as Array<{ key: string; value: unknown }>).find(
				(e) => e.key === key,
			)?.value
		: undefined;

// ── resize ──────────────────────────────────────────────────────────────
async function resize(report: Report): Promise<void> {
	await addUser(target, ME);
	const s = await open("a", target, ME);
	const t = await ready(s, 100, 30);
	/** Lines printed before the pager stops a long list. */
	const linesOf = async () => {
		const from = t.output.length;
		await t.type("/ip/service/print detail\r");
		await pump(t, 300);
		const text = plainText(t.output.slice(from));
		await t.type("q");
		await pump(t, 100);
		return text.includes("-- [") ? text.split("\n").length - 1 : null;
	};
	report({
		case: "opened with 100 by 30",
		columns: await columnsOf(t),
		"lines on a page": await linesOf(),
	});
	const cases: Array<[string, EncEntry[]]> = [
		["60 by 20", size(60, 20)],
		["150 by 12", size(150, 12)],
		["no rows", [encU32(5, 80)]],
		["no columns", [encU32(6, 25)]],
		["0 by 0", size(0, 0)],
		["80 by 25", size(80, 25)],
	];
	for (const [label, fields] of cases) {
		const answer = brief(await ask(s, CMD_TERMINAL_RESIZE, t.id, fields, label));
		await pump(t, 150);
		report({
			case: label,
			answer,
			columns: await columnsOf(t),
			"lines on a page": await linesOf(),
		});
	}
	await t.close();
}

// ── prompts ─────────────────────────────────────────────────────────────
async function prompts(report: Report): Promise<void> {
	const [empty, expired] = [`${ME}-empty`, `${ME}-expired`];
	await addUser(agent, ME);
	await add(agent, "/user", { name: empty, group: "full", password: "" });
	await addUser(agent, expired);
	await write(agent, "POST", "/user/expire-password", { numbers: expired });
	const look = async (label: string, user: string, pass: string) => {
		const row: Json = { case: label };
		try {
			const s = await AgentSession.open(
				{ host: "127.0.0.1", port: agent.winbox, user, pass },
				{
					label,
					secrets: Object.values(readSecrets()),
					onRecord: (r) => records.push({ ...r, at: now() }),
					loginTimeoutMs: 4000,
				},
			);
			sessions.push(s);
			const { terminal: t, outcome } = await openTerminal(s, [
				encStr(1, pass),
				...size(100, 30),
				typed(),
			]);
			row["login"] = brief(outcome);
			if (t) {
				await pump(t, 1500);
				row["state"] = t.state;
				row["output"] = plainText(t.output).trim().slice(-420);
				const at = t.output.length;
				await t.type("\x03");
				await pump(t, 500);
				row["after Ctrl-C"] = [t.state, t.output.slice(at).slice(-200)];
				if (t.state === "prompt") await t.close();
			}
		} catch (e) {
			row["WinBox login"] = (e as Error).message.split("\n")[0];
		}
		report(row);
	};
	await look("a user with a password", ME, labSecret(ME));
	await look("a user without a password", empty, "");
	await look("a user whose password has expired", expired, labSecret(expired));

	// What the router prints by itself, into a line half typed.
	const s = await open("a", agent, ME);
	const t = await ready(s);
	await t.type(":put half");
	await pump(t, 200);
	const at = t.output.length;
	const wrong = await openTerminal(s, [encStr(1, "not-the-password"), typed()]);
	await pump(t, 1600);
	report({
		case: "a failed login elsewhere, while a command is being typed",
		"output of this terminal": t.output.slice(at),
		state: t.state,
	});
	await wrong.terminal?.close();
	await t.type("\x03");
	await t.close();
}

// ── kinds ───────────────────────────────────────────────────────────────
async function kinds(report: Report): Promise<void> {
	await addUser(agent, ME);
	const s = await open("a", agent, ME);
	const cases: Array<[string, number, string, string]> = [
		["1, to this router's own telnet", 1, "127.0.0.1", ""],
		["2, to this router's own ssh, with a user", 2, "127.0.0.1", "nobody"],
		["3, to the other router's ether2 by MAC", 3, target.nic.toUpperCase(), ""],
		["1, without an address", 1, "", ""],
		["4", 4, "", ""],
	];
	for (const [label, kind, address, user] of cases) {
		const { terminal: t, outcome } = await openTerminal(s, [
			...size(100, 30),
			typed(),
			encU32(8, kind),
			...(address ? [encStr(9, address)] : []),
			...(user ? [encStr(10, user)] : []),
		]);
		const row: Json = { case: label, login: brief(outcome) };
		if (t) {
			await waitFor(async () => {
				await pump(t, 50);
				return /(Login:|<y\/n>)\s*$/.test(t.output) || t.state === "closed";
			}, 4000);
			row["state"] = t.state;
			// A host key belongs to the lab; its shape is enough.
			row["output"] = plainText(t.output)
				.replace(/SHA256:\S+/, "SHA256:<key>")
				.replace(address || "\0", "<address>");
			if (t.state !== "closed") await t.close();
		}
		report(row);
	}
}

const PARTS: Record<string, Pick<Part, "commands" | "body">> = {
	login: { body: login, commands: [] },
	policy: {
		body: policy,
		commands: [
			"/user/group/add name=t1-policy policy=read,winbox",
			"/user/group/set numbers=t1-policy policy=read,winbox,!local",
		],
	},
	data: { body: data, commands: [] },
	flow: { body: flow, commands: [] },
	close: { body: close, commands: ["/user/active/remove numbers=*10"] },
	sessions: { body: several, commands: [] },
	limit: { body: limit, commands: [] },
	turnover: { body: turnover, commands: [] },
	running: { body: running, commands: [] },
	resize: { body: resize, commands: [] },
	prompts: {
		body: prompts,
		commands: ["/user/expire-password numbers=t1-prompts-expired"],
	},
	kinds: { body: kinds, commands: [] },
};
const part = PARTS[name];
if (!part) throw new Error(`usage: t1.ts ${Object.keys(PARTS).join("|")}`);
/** The rows of this part, and nobody else's; none before, none after. */
async function snapshot(): Promise<Json> {
	const own = async (m: Machine, path: string) =>
		(await m.rows(path)).filter((r) => r["name"]?.startsWith(ME)).length;
	const all = async () => ({
		users: [await own(agent, "/user"), await own(target, "/user")],
		groups: [await own(agent, "/user/group"), await own(target, "/user/group")],
		sessions: [
			await own(agent, "/user/active"),
			await own(target, "/user/active"),
		],
	});
	// A closed session's row can stay for a moment.
	await waitFor(async () => (await all()).sessions.join() === "0,0", 5000, 200);
	return all();
}
// The full transcript; trim.ts makes the one for the repo.
const transcripts = join(LAB_DIR, "transcripts/t1");
mkdirSync(transcripts, { recursive: true });
await runPart({
	dir: import.meta.dir,
	leg: "t1",
	name,
	transcripts,
	snapshot,
	body: async (report) => {
		try {
			await part.body(report);
		} finally {
			// Before the users go, which would end the sessions in their own way.
			await Promise.all(sessions.map((s) => s.close()));
		}
	},
	commands: ["/user/add name=t1-any group=full password=PLACEHOLDER", ...part.commands],
});
process.exit(0);
