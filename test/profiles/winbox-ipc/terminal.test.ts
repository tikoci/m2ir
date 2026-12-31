// The WinBox terminal on a direct session, on 7.25.3.
//
// Schema under test: profiles/winbox-ipc/terminal.yaml, and the mepty commands
// in commands.yaml. The records are fixtures/winbox-ipc/7.25.3-terminal.jsonl.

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
	case: string;
	request: Message;
	reply: Message | null;
}
type Row =
	| ({
			kind: "login";
			state: string;
			colored?: boolean;
			questions?: number;
	  } & Exchange)
	| ({ kind: "policy" } & Exchange)
	| ({
			kind: "not-mine";
			session: string;
			openedBy: string | null;
			opened: Message | null;
	  } & Exchange)
	| {
			kind: "resize";
			request: Message;
			reply: Message;
			shown: { columns: number; lines: number };
	  }
	| {
			kind: "close";
			case: string;
			request: Message | null;
			reply: Message | null;
			pushed: Message | null;
			rowsLeft: string[];
	  }
	| {
			kind: "window";
			opened: Message;
			output: Message;
			input: Message;
			acknowledgement: Message;
			id: number;
			messages: ["rx" | "tx", number, number | null][];
	  }
	| { kind: "connection-type"; case: string; state: string; output: string }
	| {
			kind: "limit";
			case: string;
			"with a prompt"?: number;
			"the others"?: ({ state: string; output: string } | string)[];
			state?: string;
			states?: string[];
	  };

interface Arg {
	key: number;
	name: string | null;
	tcodes: number[];
	required: boolean;
	credential?: boolean;
}
const doc = loadYamlDoc<{
	process: { "sys-to": number[] };
	messages: Record<
		"login" | "data" | "resize" | "close",
		{ command: number; args: Arg[]; response?: Arg[] }
	>;
	errors: { errno: number; name: string }[];
	policies: { "by-connection-type": Record<string, string> };
	window: { size: number };
	closing: {
		ways: { way: string; pushed: boolean; "rows-left": string[] }[];
	};
	limit: { "with-prompt": number };
	prompts: { "ends-with": string; state: string }[];
	"connection-types": Record<string, { name: string | null }>;
}>("profiles/winbox-ipc/terminal.yaml");
const commands = loadYamlDoc<{
	"handler-private": Record<string, { "canonical-name": string }>;
}>("profiles/winbox-ipc/commands.yaml")["handler-private"];

const rows = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-terminal.jsonl"),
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

const [SYS_TO, SYS_FROM] = [0xff0001, 0xff0002];
const [SYS_CMD, SYS_ERRNO] = [0xff0007, 0xff0008];
const STD_ID = 0xfe0001;
const value = (m: Message | null, key: number) =>
	m ? findEntry(m.entries, fmtKey(key))?.value : undefined;
const tcode = (m: Message, key: number) =>
	Number(required(findEntry(m.entries, fmtKey(key)), fmtKey(key)).tcode);
const arg = (message: keyof typeof doc.messages, name: string) =>
	required(
		doc.messages[message].args.find((a) => a.name === name),
		`${message} ${name}`,
	);
const errnoOf = (name: string) =>
	required(
		doc.errors.find((e) => e.name === name),
		name,
	).errno;

/**
 * Path, and every private key and tcode as the schema has them, with none of
 * the required ones left out.
 */
function expectFields(
	name: string,
	args: Arg[],
	m: Message,
	by: number,
	without: (string | null)[] = [],
) {
	expect([name, value(m, by)]).toEqual([name, doc.process["sys-to"]]);
	for (const a of args.filter((x) => x.required && !without.includes(x.name)))
		expect([name, a.name, value(m, a.key) !== undefined]).toEqual([
			name,
			a.name,
			true,
		]);
	for (const e of m.entries.filter((x) => !x.key.startsWith("0xff"))) {
		const known = args.find((a) => fmtKey(a.key) === e.key);
		expect([name, e.key, known !== undefined]).toEqual([name, e.key, true]);
		expect(known?.tcodes).toContain(Number(e.tcode));
		if (known?.credential) expect(e.value).toBe("<redacted>");
	}
}
/** The same with the command. A message of the router has the path in SYS_FROM. */
function expectKnown(
	name: keyof typeof doc.messages,
	m: Message,
	by: typeof SYS_TO | typeof SYS_FROM = SYS_TO,
	without: string[] = [],
) {
	const { command, args } = doc.messages[name];
	expect(value(m, SYS_CMD)).toBe(command);
	expectFields(name, args, m, by, without);
}
const known = (m: Message) =>
	["password", "columns", "rows"].map(
		(n) => value(m, arg("login", n).key) !== undefined,
	);

describe("messages", () => {
	test("commands.yaml has the four commands", () => {
		const names = Object.fromEntries(
			Object.entries(doc.messages).map(([name, m]) => [
				name,
				Object.entries(commands).find(([k]) => Number(k) === m.command)?.[1]?.[
					"canonical-name"
				],
			]),
		);
		expect(names).toEqual({
			login: "meptyLogin",
			data: "meptyData",
			resize: "meptyResize",
			close: "meptyClose",
		});
	});

	test("the keys and types are those of the schema", () => {
		const w = required(of("window")[0], "window");
		expectKnown("data", w.output, SYS_FROM);
		for (const m of [w.input, w.acknowledgement]) expectKnown("data", m);
		const [bytes, received] = ["bytes", "received"].map(
			(n) => arg("data", n).key,
		) as [number, number];
		expect(value(w.output, bytes)).toMatch(/^hex:/);
		expect(value(w.input, bytes)).toMatch(/^hex:/);
		expect(typeof value(w.input, received)).toBe("number");
		expect(typeof value(w.acknowledgement, received)).toBe("number");
		expect(value(w.acknowledgement, bytes)).toBeUndefined();
		// tik4net's case sends keys the router does not read.
		for (const r of of("login"))
			if (!r.case.startsWith("tik4net")) expectKnown("login", r.request);
		for (const r of of("policy")) expectKnown("login", r.request);
		// Two cases leave a number out, to see that the router ignores them.
		const left = of("resize").map((r) => {
			const without = ["columns", "rows"].filter(
				(n) => value(r.request, arg("resize", n).key) === undefined,
			);
			expectKnown("resize", r.request, SYS_TO, without);
			return without.join();
		});
		expect(left).toEqual(["", "", "rows", "columns", "", ""]);
		for (const r of of("close")) {
			if (r.request) expectKnown("close", r.request);
			if (r.pushed) expectKnown("close", r.pushed, SYS_FROM);
		}
	});

	test("the reply to a login has the terminal id and no other private key", () => {
		const response = required(doc.messages.login.response, "response");
		for (const r of of("login"))
			expectFields("login reply", response, r.reply as Message, SYS_FROM);
	});

	test("the router's output has a terminal id and no count", () => {
		const w = required(of("window")[0], "window");
		const { output } = w;
		for (const m of [w.opened, output, w.input, w.acknowledgement])
			expect(value(m, STD_ID)).toBe(w.id);
		expect(value(output, arg("data", "received").key)).toBeUndefined();
		expect([0x30, 0x31]).toContain(tcode(output, arg("data", "bytes").key));
	});
});

describe("login", () => {
	test("every login is answered with an id, also one with a wrong password", () => {
		for (const r of of("login")) {
			expect(value(r.reply, SYS_ERRNO)).toBeUndefined();
			expect(typeof value(r.reply, STD_ID)).toBe("number");
		}
		const refused = of("login").filter((r) => r.state !== "prompt");
		expect(refused.map((r) => [r.case, r.state])).toEqual([
			["without 1", "login"],
			["1 is wrong", "login"],
			["no fields", "login"],
		]);
	});

	test("the router asks for the size unless it got both parts", () => {
		const local = of("login").filter(
			(r) => r.state === "prompt" && !r.case.includes("+c"),
		);
		expect(local.length).toBe(9);
		for (const r of local) {
			const [, columns, lines] = known(r.request);
			expect([r.case, r.questions]).toEqual([
				r.case,
				columns && lines ? 0 : 12,
			]);
			expect(r.colored).toBe(true);
		}
	});

	test("+c brings the questions back, +ct30h100w does not", () => {
		const options = of("login").filter((r) => r.case.includes("+c"));
		expect(options.length).toBe(5);
		for (const r of options) {
			expect(r.colored).toBe(false);
			expect([r.case, r.questions]).toEqual([
				r.case,
				r.case.includes("+ct30h100w") ? 0 : 12,
			]);
		}
	});
});

test("a login is refused only without the policy of its connection type", () => {
	const type = arg("login", "connection-type").key;
	const seen = { ok: 0, refused: 0 };
	for (const r of of("policy")) {
		const needed = required(
			doc.policies["by-connection-type"][String(value(r.request, type) ?? 0)],
			"policy",
		);
		// "all", "all but x", "winbox only" and "winbox and x".
		const has = r.case.startsWith("all")
			? r.case !== `all but ${needed}`
			: r.case.endsWith(` and ${needed}`);
		expect([r.case, needed, value(r.reply, SYS_ERRNO)]).toEqual([
			r.case,
			needed,
			has ? undefined : errnoOf("ERROR_NOTALLOWED"),
		]);
		seen[has ? "ok" : "refused"]++;
	}
	expect(seen.ok).toBeGreaterThan(30);
	expect(seen.refused).toBeGreaterThanOrEqual(5);
});

describe("window", () => {
	const { messages } = required(of("window")[0], "window");

	test("output comes only while no more than the window is unacknowledged", () => {
		let [sent, received] = [0, 0];
		let typed = false;
		// Gaps, as the router sees them, at each message of the client.
		const stopped: number[] = [];
		const resumed: number[] = [];
		messages.forEach(([direction, bytes, count], i) => {
			const gap = () => (sent - received) >>> 0;
			if (direction === "rx") {
				expect(gap()).toBeLessThanOrEqual(doc.window.size);
				sent += bytes;
				return;
			}
			if (count !== null) received = count;
			if (typed)
				(messages[i + 1]?.[0] === "rx" ? resumed : stopped).push(gap());
			// The long output starts with the first keystrokes.
			typed ||= bytes > 0;
		});
		expect(sent).toBeGreaterThan(5 * doc.window.size);
		// The two sides of the bound, one byte apart.
		expect(Math.max(...resumed)).toBe(doc.window.size);
		expect(Math.min(...stopped)).toBe(doc.window.size + 1);
	});

	test("a count above what was sent stops the output", () => {
		let sent = 0;
		const ahead = messages.flatMap(([direction, bytes, count], i) => {
			if (direction === "rx") sent += bytes;
			return direction === "tx" && count !== null && count > sent
				? [[count - sent, messages[i + 1]?.[0]]]
				: [];
		});
		expect(ahead).toEqual([
			[1, "tx"],
			[1000000, "tx"],
		]);
	});
});

test("resize needs both numbers", () => {
	const [columns, lines] = ["columns", "rows"].map(
		(n) => arg("resize", n).key,
	) as [number, number];
	let shown = { columns: 100, lines: 30 };
	for (const r of of("resize")) {
		const [c, l] = [value(r.request, columns), value(r.request, lines)];
		if (c && l) shown = { columns: c as number, lines: l as number };
		expect(r.shown).toEqual(shown);
		expect(value(r.reply, SYS_ERRNO)).toBeUndefined();
	}
	expect(of("resize").length).toBe(6);
});

test("each way of closing leaves the rows and sends the message listed", () => {
	const name: Record<string, string> = {
		"close, as a request": "client-close",
		"close, no answer asked for": "client-close",
		"/quit": "quit-command",
		"Ctrl-D": "ctrl-d",
		"the terminal's row removed": "terminal-row-removed",
		"the session's row removed": "session-row-removed",
		"the client's socket closed": "socket-closed",
	};
	const seen = of("close").map((r) => ({
		way: name[r.case],
		pushed: r.pushed !== null,
		"rows-left": r.rowsLeft,
	}));
	expect(new Set(seen.map((s) => s.way)).size).toBe(doc.closing.ways.length);
	for (const s of seen) expect(doc.closing.ways).toContainEqual(s as never);
});

test("another session's id is refused like one nobody has", () => {
	const cases = of("not-mine");
	const { data, resize, close } = doc.messages;
	const [mine] = cases.map((r) => value(r.request, STD_ID));
	expect(
		cases.map((r) => [value(r.request, SYS_CMD), value(r.request, STD_ID)]),
	).toEqual([
		[data.command, mine],
		[resize.command, mine],
		[close.command, mine],
		[data.command, 0xffff],
	]);
	expect(typeof mine).toBe("number");
	expect(mine).not.toBe(0xffff);
	expect(cases.map((r) => value(r.opened, STD_ID))).toEqual([
		mine,
		mine,
		mine,
		undefined,
	]);
	expect(cases.map((r) => [r.session, r.openedBy])).toEqual([
		["b", "a"],
		["b", "a"],
		["b", "a"],
		["b", null],
	]);
	for (const r of cases)
		expect(value(r.request, SYS_TO)).toEqual(doc.process["sys-to"]);
	for (const r of cases)
		expect(value(r.reply, SYS_ERRNO)).toBe(errnoOf("ERROR_UNKNOWNID"));
});

test("the terminal over the limit shows only the login prompt", () => {
	const [filled] = of("limit");
	expect(filled?.["with a prompt"]).toBe(doc.limit["with-prompt"]);
	const prompt = required(
		doc.prompts.find((p) => p.state === "login"),
		"login",
	);
	// One of the same user and one of another, which stay so as two close.
	const waiting = { state: "login", output: prompt["ends-with"].trim() };
	expect(filled?.["the others"]).toEqual([waiting, waiting]);
	for (const closed of ["1 closed", "2 closed"])
		expect(of("limit").find((r) => r.case === closed)?.["the others"]).toEqual([
			"login",
			"login",
		]);
	// 23 at a prompt and 2 without one, then the 2 closed.
	expect(of("limit").at(-2)?.state).toBe("login");
	expect(of("limit").at(-1)?.states).toEqual(["prompt", "prompt", "login"]);
});

test("the connection types end in a prompt of the list or a close", () => {
	const cases = of("connection-type");
	const types = Object.keys(doc["connection-types"]).filter((k) =>
		/\d/.test(k),
	);
	for (const c of cases) expect(types).toContain(c.case[0] ?? "");
	const end = (c: (typeof cases)[number]) =>
		c.state === "closed"
			? "closed"
			: doc.prompts.find((p) =>
					c.output.trimEnd().endsWith(p["ends-with"].trim()),
				)?.state;
	expect(cases.map(end)).toEqual([
		"login",
		"host-key",
		"login",
		"closed",
		"closed",
	]);
});
