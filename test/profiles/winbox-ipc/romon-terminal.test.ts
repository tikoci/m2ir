// The WinBox terminal through a RoMON link, next to a direct one, on 7.25.3.
//
// Schema under test: `romon-link` in profiles/winbox-ipc/terminal.yaml, the
// added keys of romon-relay in mproxy.yaml, and the end of a message in
// transport.yaml. The records are
// fixtures/winbox-ipc/7.25.3-romon-terminal.jsonl.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
	type FixtureEntry,
	findEntry,
	fmtKey,
	loadYamlDoc,
	repoPath,
	required,
} from "./m2-replay";

interface Message {
	entries: FixtureEntry[];
}
interface Exchange {
	request: Message;
	reply: Message | null;
}
type Row =
	| { kind: "same"; case: string; direct: Exchange; relayed: Exchange }
	| ({ kind: "policy"; case: string; state: string | null } & Exchange)
	| ({ kind: "not-mine"; case: string } & Exchange)
	| {
			kind: "ids";
			ids: Record<string, number>;
			"lines, and only its own": [number, boolean][];
	  }
	| {
			kind: "end";
			case: string;
			opened: Message;
			pushed: Message[];
			rowsLeft: string[];
	  }
	| {
			kind: "chunks";
			case: string;
			"chunks of one"?: number[];
			"an empty chunk after any"?: boolean;
			"answers by size"?: Record<string, string[]>;
	  };

const doc = loadYamlDoc<{
	process: { "sys-to": number[] };
	messages: Record<string, { command: number }>;
	errors: { errno: number; name: string }[];
	policies: { "by-connection-type": Record<string, string> };
	"romon-link": {
		"sys-to": string;
		"target-user-needs": string[];
		"agent-user-needs": string[];
		ends: {
			way: string;
			pushed: boolean;
			logout: boolean;
			"rows-left": string[];
		}[];
	};
}>("profiles/winbox-ipc/terminal.yaml");
const relay = loadYamlDoc<{
	"romon-relay": {
		routing: { "added-keys": { key: number; value: unknown }[] };
		"link-scope": { errno: number };
		"link-end": { command: number; "messages-to": { opener: number } };
	};
}>("profiles/winbox-ipc/mproxy.yaml")["romon-relay"];
const transport = loadYamlDoc<{
	reassembly: { announced: Record<string, string> };
}>("profiles/winbox-ipc/transport.yaml");

const rows = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-romon-terminal.jsonl"),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.slice(1)
	.map((l) => JSON.parse(l) as Row);
const of = <K extends Row["kind"]>(kind: K) => {
	const found = rows.filter((r) => r.kind === kind) as Extract<
		Row,
		{ kind: K }
	>[];
	if (found.length === 0) throw new Error(`no ${kind} records`);
	return found;
};
const [SYS_TO, SYS_FROM, SYS_CMD] = [0xff0001, 0xff0002, 0xff0007];
const [SYS_REQID, SYS_ERRNO, SYS_TRACE] = [0xff0006, 0xff0008, 0xff001c];
const STD_ID = 0xfe0001;
const RELAY = 2;
const link = doc["romon-link"];
const value = (m: Message | null, key: number) =>
	m ? findEntry(m.entries, fmtKey(key))?.value : undefined;
const errnoOf = (name: string) =>
	required(
		doc.errors.find((e) => e.name === name),
		name,
	).errno;

/** The entries that must agree: ids and paths are each session's own. */
const content = (m: Message | null, without: number[] = []) =>
	(m?.entries ?? [])
		.filter(
			(e) =>
				![SYS_TO, SYS_FROM, SYS_REQID, SYS_TRACE, STD_ID, ...without]
					.map(fmtKey)
					.includes(e.key),
		)
		.map((e) => [e.key, e.value]);

describe("the same terminal", () => {
	const pairs = of("same");

	test("requests differ in the path only", () => {
		expect(link["sys-to"]).toBe("[2, link, 76]");
		expect(pairs.length).toBeGreaterThan(9);
		for (const { case: name, direct, relayed } of pairs) {
			const to = value(relayed.request, SYS_TO) as number[];
			expect([name, to[0], to.slice(2)]).toEqual([
				name,
				RELAY,
				value(direct.request, SYS_TO) as number[],
			]);
			expect(to.slice(2)).toEqual(doc.process["sys-to"]);
			expect(content(relayed.request)).toEqual(content(direct.request));
		}
	});

	test("replies differ in the keys that every relayed reply has", () => {
		const added = relay.routing["added-keys"].map((a) => a.key);
		const seen = new Set<unknown>();
		for (const { case: name, direct, relayed } of pairs) {
			expect([name, content(relayed.reply, added)]).toEqual([
				name,
				content(direct.reply, added),
			]);
			for (const key of added)
				expect([name, value(relayed.reply, key) !== undefined]).toEqual([
					name,
					true,
				]);
			// One entry of each router passed.
			for (const [reply, routers] of [
				[direct.reply, 1],
				[relayed.reply, 2],
			] as const)
				expect(
					(value(reply, SYS_TRACE) as string[]).filter((t) =>
						t.startsWith("msg-proxy-"),
					).length,
				).toBe(routers);
			seen.add(value(relayed.reply, SYS_ERRNO));
		}
		expect(seen).toEqual(
			new Set([
				undefined,
				errnoOf("ERROR_UNKNOWNID"),
				errnoOf("ERROR_NOTALLOWED"),
			]),
		);
	});
});

test("a prompt through a link needs the policies of the schema", () => {
	const telnet = doc.policies["by-connection-type"]["0"] as string;
	let [prompts, others] = [0, 0];
	for (const r of of("policy")) {
		if (r.case.startsWith("agent user")) {
			// A terminal on the agent itself: its user has what a link needs.
			expect(r.case).toContain(link["agent-user-needs"].join(" and "));
			expect(value(r.reply, SYS_ERRNO)).toBe(errnoOf("ERROR_NOTALLOWED"));
			continue;
		}
		const groups = /has (all but (\w+)|all$|only (.+))$/.exec(r.case);
		const has = (p: string) =>
			groups?.[3] ? groups[3].split(/, | and /).includes(p) : groups?.[2] !== p;
		const relayed = r.case.startsWith("relayed");
		const missing = (
			relayed ? link["target-user-needs"] : ["winbox", telnet]
		).filter((p) => !has(p));
		const refused = missing.includes(telnet);
		expect([r.case, value(r.reply, SYS_ERRNO)]).toEqual([
			r.case,
			refused ? errnoOf("ERROR_NOTALLOWED") : undefined,
		]);
		expect([r.case, typeof value(r.reply, STD_ID)]).toEqual([
			r.case,
			refused ? "undefined" : "number",
		]);
		// All of them left the connection type out, which is 0.
		expect(value(r.request, 0x000008)).toBeUndefined();
		if (!refused)
			expect([r.case, r.state]).toEqual([
				r.case,
				missing.length ? "login" : "prompt",
			]);
		missing.length ? others++ : prompts++;
	}
	expect([prompts, others]).toEqual([7, 5]);
});

test("a terminal is told by path and id", () => {
	const [five] = of("ids");
	expect(five?.ids["link 1"]).toBe(five?.ids["the agent's own"] as number);
	expect(five?.["lines, and only its own"]).toEqual(
		Array.from({ length: 5 }, () => [40, true]),
	);
	const answers = of("not-mine").map((r) => value(r.reply, SYS_ERRNO));
	const unknown = errnoOf("ERROR_UNKNOWNID");
	expect(answers).toEqual([
		unknown,
		unknown,
		unknown,
		relay["link-scope"].errno,
	]);
});

test("what each end sends and leaves behind", () => {
	const ways: Record<string, string> = {
		"terminal closed, as a request": "client-close",
		"the terminal's row removed on the target": "terminal-row-removed",
		"link removed by the client": "link-removed-by-client",
		"the link's row removed on the target": "link-row-removed",
		"the client's socket closed": "socket-closed",
		"the client's row removed on the agent": "session-row-removed-on-agent",
		"RoMON off on the agent": "agent-romon-off",
	};
	const ends = of("end");
	expect(ends.map((r) => ways[r.case]).sort()).toEqual(
		link.ends.map((e) => e.way).sort(),
	);
	for (const r of ends) {
		const rule = link.ends.find((e) => e.way === ways[r.case]);
		const own = (value(r.opened, SYS_FROM) as number[])[1];
		const closes = r.pushed.filter(
			(m) => value(m, SYS_CMD) === doc.messages["close"]?.command,
		);
		const logouts = r.pushed.filter(
			(m) => value(m, SYS_CMD) === relay["link-end"].command,
		);
		expect([r.case, closes.length, logouts.length, r.rowsLeft]).toEqual([
			r.case,
			rule?.pushed ? 1 : 0,
			rule?.logout ? relay["link-end"]["messages-to"].opener : 0,
			rule?.["rows-left"] ?? [],
		]);
		for (const m of closes)
			expect(value(m, STD_ID)).toBe(value(r.opened, STD_ID));
		for (const m of r.pushed)
			expect((value(m, SYS_FROM) as number[])[1]).toBe(own);
	}
});

describe("where a message ends", () => {
	const FULL = 255;
	const [fromRouter, ...toRouter] = of("chunks");

	test("a last chunk that is full has nothing after it", () => {
		const chunks = fromRouter?.["chunks of one"] ?? [];
		expect(chunks.length).toBe(14);
		expect(new Set(chunks)).toEqual(new Set([FULL]));
		expect(fromRouter?.["an empty chunk after any"]).toBe(false);
		// An encrypted message leaves out 18 bytes, and its body is whole blocks.
		const rule = transport.reassembly.announced["6"];
		expect(rule).toBe("2 + 16 + enc_length");
		const size = chunks.reduce((n, c) => n + c, 0);
		expect((size - 18) % 16).toBe(0);
		const smaller = Array.from({ length: 13 }, (_, i) => (i + 1) * FULL);
		expect(smaller.filter((n) => (n - 18) % 16 === 0)).toEqual([]);
	});

	test("the router takes such a message with and without an empty chunk", () => {
		const sizes = toRouter.flatMap((c) =>
			Object.entries(c["answers by size"] ?? {}),
		);
		const full = sizes.filter(([size]) => size.startsWith("3570 "));
		expect(full.map(([size]) => size)).toEqual([
			"3570 bytes, an empty chunk after it",
			"3570 bytes, nothing after it",
		]);
		// An answer to each, here that nobody has the terminal id in it.
		for (const [, answers] of sizes)
			expect(new Set(answers.map(Number))).toEqual(
				new Set([errnoOf("ERROR_UNKNOWNID")]),
			);
		expect(full.map(([, answers]) => answers.length)).toEqual([4, 4]);
	});
});
