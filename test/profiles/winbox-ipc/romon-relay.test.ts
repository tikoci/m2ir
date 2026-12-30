// Requests through a RoMON link, next to the same ones sent directly, 7.25.3.
//
// Schema under test: romon-relay in profiles/winbox-ipc/mproxy.yaml, its
// routing, link-scope, forwarding, trace and errors. The messages are
// fixtures/winbox-ipc/7.25.3-romon-relay.jsonl.
//
// Rule: the relayed message is predicted from the direct one and the YAML.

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
	source: string;
}
interface Exchange {
	request: Message;
	reply: Message | null;
}
type Row =
	| {
			kind: "same-request";
			case: string;
			direct: Exchange[];
			relayed: Exchange;
	  }
	| ({ kind: "write"; case: string } & Exchange)
	| { kind: "push"; message: Message }
	| { kind: "shared-id"; exchanges: Exchange[] }
	| ({ kind: "link-use"; openedBySession: number[] } & Exchange)
	| ({ kind: "connect-timeout"; ms: number } & Exchange)
	| ({ kind: "nested" } & Exchange)
	| { kind: "snapshot"; request: Message; push: Message | null }
	| {
			kind: "forwarded";
			forged: string;
			sent: FixtureEntry[];
			message: Message;
	  };

const relay = loadYamlDoc<{
	"romon-relay": {
		errors: { errno: number; name: string; errstr: string | null }[];
		routing: {
			"added-keys": { key: number; name: string | null; value: unknown }[];
			"match-replies-on": { key: number; name: string; compare: string }[];
		};
		"link-scope": { errno: number; name: string; "missing-keys": number[] };
		forwarding: {
			"set-by-agent": number[];
			dropped: { key: number; tcode: number }[];
		};
		trace: { key: number };
	};
}>("profiles/winbox-ipc/mproxy.yaml")["romon-relay"];
const sysKeys = loadYamlDoc<{
	keys: Record<string, { "canonical-name": string }>;
}>("profiles/winbox-ipc/sys-keys.yaml").keys;
const errorNames = loadYamlDoc<{
	errors: Record<string, { "canonical-name": string }>;
}>("profiles/winbox-ipc/std-errors.yaml").errors;

const rows: Row[] = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-romon-relay.jsonl"),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.slice(1)
	.map((l) => JSON.parse(l));
const of = <K extends Row["kind"]>(kind: K) =>
	rows.filter((r): r is Extract<Row, { kind: K }> => r.kind === kind);

const sys = (name: string) => {
	const hit = Object.entries(sysKeys).find(
		([, k]) => k["canonical-name"] === name,
	);
	return fmtKey(Number(required(hit, name)[0]));
};
const get = (m: Message, key: string) => findEntry(m.entries, key)?.value;
const path = (m: Message, name: string) => get(m, sys(name)) as number[];
const TRACE = fmtKey(relay.trace.key);
const trace = (m: Message) => get(m, TRACE) as string[];
const proxies = (m: Message) =>
	trace(m).filter((s) => s.startsWith("msg-proxy-")).length;
const added = relay.routing["added-keys"].map((a) => fmtKey(a.key));
/** Written disk sectors, the exception that the YAML names. */
const VOLATILE: Record<string, string[]> = {
	resource: ["0x000013", "0x000014"],
};
const ROWS = "0xfe0002";
/** Rows a list reply had. The fixture keeps the first and this number. */
const rowCount = (e: FixtureEntry) =>
	(e as { "rows-in-reply"?: number })["rows-in-reply"] ?? null;
/** Of a list, the fixture keeps the first row and the number of rows. */
const content = (m: Message, skip: string[]) =>
	Object.fromEntries(
		m.entries
			.filter((e) => !skip.includes(e.key))
			.map((e) => [e.key, [e.tcode, e.value, rowCount(e)]]),
	);

describe("romon-relay routing", () => {
	test("a relayed reply is the direct one plus the listed keys", () => {
		const cases = of("same-request");
		expect(cases.length).toBe(13);
		let answered = 0;
		let shorter = 0;
		for (const c of cases) {
			const relayed = c.relayed.reply;
			expect(c.direct.length).toBe(2);
			for (const d of c.direct) expect(d.reply === null).toBe(relayed === null);
			if (relayed) answered++;
		}
		for (const [c, direct, relayed] of cases.flatMap((c) =>
			c.direct.flatMap(({ reply }) =>
				reply && c.relayed.reply ? [[c, reply, c.relayed.reply] as const] : [],
			),
		)) {
			const skip = [
				...[sys("SYS_REQID"), sys("SYS_FROM"), TRACE],
				...(VOLATILE[c.case] ?? []),
			];
			expect(content(relayed, [...skip, ...added])).toEqual(
				content(direct, skip),
			);
			for (const key of added) expect(get(direct, key)).toBeUndefined();
			const [relayPath, link] = path(c.relayed.request, "SYS_TO");
			expect(path(relayed, "SYS_FROM")).toEqual([
				relayPath ?? -1,
				link ?? -1,
				...path(direct, "SYS_FROM"),
			]);
			if (
				path(relayed, "SYS_FROM").length <
				path(c.relayed.request, "SYS_TO").length
			)
				shorter++;
			expect([proxies(direct), proxies(relayed)]).toEqual([1, 2]);
		}
		// Twice, once for each direct run.
		expect([answered, shorter]).toEqual([12, 2]);
	});

	test("the row counts that the comparison uses are there", () => {
		const counts = Object.fromEntries(
			of("same-request").flatMap((c) => {
				const replies = [...c.direct, c.relayed].flatMap((x) => x.reply ?? []);
				const all = replies.map((r) => {
					const list = findEntry(r.entries, ROWS);
					return list ? rowCount(list) : null;
				});
				return all.some((n) => n !== null) ? [[c.case, all]] : [];
			}),
		);
		expect(counts).toEqual({
			interfaces: [3, 3, 3],
			"interfaces, config only": [3, 3, 3],
			policies: [36, 36, 36],
			sessions: [8, 8, 8],
		});
	});

	test("the added keys have the listed values, in replies and pushes", () => {
		const messages = [
			...of("same-request").flatMap((c) => c.relayed.reply ?? []),
			...of("push").map((p) => p.message),
		];
		expect(messages.length).toBe(17);
		for (const m of messages)
			for (const a of relay.routing["added-keys"]) {
				const value = get(m, fmtKey(a.key));
				if (a.value === "all zero") expect(value).toMatch(/^hex:0{32}$/);
				else expect(value).toBe(a.value as number);
				if (a.name) expect(sys(a.name)).toBe(fmtKey(a.key));
			}
	});

	test("the listed keys, both of them, pair each reply with its request", () => {
		const prefix = (path: unknown) => {
			const p = path as number[];
			return p[0] === 2 && p.length > 2 ? p.slice(0, 2) : [];
		};
		const compare: Record<string, (from: unknown, to: unknown) => boolean> = {
			equal: (reply, request) => reply === request,
			"link-prefix": (from, to) => `${prefix(from)}` === `${prefix(to)}`,
		};
		type Rule = (typeof rules)[number];
		const rules = relay.routing["match-replies-on"];
		// A reply names in SYS_FROM what the request named in SYS_TO.
		const matches = (request: Message, reply: Message, rs: Rule[]) =>
			rs.every((r) =>
				required(compare[r.compare], r.compare)(
					get(reply, fmtKey(r.key)),
					get(request, r.name === "SYS_FROM" ? sys("SYS_TO") : fmtKey(r.key)),
				),
			);
		// All of one agent session: the 12 answered relayed requests, one of
		// them answered from a shorter path, and one id on three paths.
		const pool = [
			...of("same-request").map((c) => c.relayed),
			...of("shared-id").flatMap((x) => x.exchanges),
		].flatMap(({ request, reply }) => (reply ? [{ request, reply }] : []));
		expect(pool.length).toBe(15);
		const ambiguous = (rs: Rule[]) =>
			pool.filter(
				({ reply }) =>
					pool.filter((p) => matches(p.request, reply, rs)).length !== 1,
			).length;
		for (const { request, reply } of pool)
			expect(matches(request, reply, rules)).toBe(true);
		for (const r of rules) expect(sys(r.name)).toBe(fmtKey(r.key));
		expect(ambiguous(rules)).toBe(0);
		for (const r of rules)
			expect(ambiguous(rules.filter((x) => x !== r))).toBeGreaterThan(0);
	});

	test("the target user's rights decide on a write", () => {
		const errno = Object.fromEntries(
			of("write").map((w) => [
				w.case,
				get(required(w.reply ?? undefined, w.case), sys("SYS_ERRNO")),
			]),
		);
		expect(errno).toEqual({
			"add, relayed": undefined,
			"target user read-only": 0xfe0009,
			"agent user read-only": undefined,
			"control, on the agent": 0xfe0009,
		});
	});
});

describe("romon-relay links", () => {
	test("a link id works only on the session that opened it", () => {
		const scope = relay["link-scope"];
		expect(errorNames[String(scope.errno)]?.["canonical-name"]).toBe(
			scope.name,
		);
		const seen = { answered: 0, refused: 0, silent: 0 };
		for (const use of of("link-use")) {
			const to = path(use.request, "SYS_TO");
			const link = to[1] ?? 0;
			if (!use.reply) {
				// Open question: no answer, not even a refusal.
				expect(link & 0xff).toBe(0);
				seen.silent++;
				continue;
			}
			expect(path(use.reply, "SYS_FROM")).toEqual(to);
			const own = use.openedBySession.includes(link);
			expect(get(use.reply, sys("SYS_ERRNO"))).toBe(
				own ? undefined : scope.errno,
			);
			for (const key of scope["missing-keys"])
				expect(get(use.reply, fmtKey(key)) === undefined).toBe(!own);
			seen[own ? "answered" : "refused"]++;
		}
		expect(seen).toEqual({ answered: 5, refused: 6, silent: 2 });
	});

	test("an id nobody has is refused as a timeout after 5 s", () => {
		const [c, ...more] = of("connect-timeout");
		expect(more.length).toBe(0);
		const reply = required(c?.reply ?? undefined, "timeout");
		const error = required(
			relay.errors.find((e) => e.errstr === "timeout"),
			"timeout",
		);
		expect(get(reply, sys("SYS_ERRNO"))).toBe(error.errno);
		expect(get(reply, sys("SYS_ERRSTR"))).toBe("timeout");
		expect(Math.abs((c?.ms ?? 0) - 5000)).toBeLessThan(50);
	});

	test("a link through a link passes one proxy more", () => {
		const [n] = of("nested");
		const reply = required(n?.reply ?? undefined, "nested");
		expect(path(reply, "SYS_FROM").length).toBe(6);
		expect(proxies(reply)).toBe(3);
	});
});

describe("romon-relay forwarding", () => {
	const forwarded = of("forwarded");
	const plain = required(
		forwarded.find((f) => f.forged === "nothing forged"),
		"plain",
	).message;
	const { "set-by-agent": own, dropped } = relay.forwarding;

	test("the YAML predicts what becomes of every entry a client adds", () => {
		expect(forwarded.length).toBe(10);
		const fate = { replaced: 0, dropped: 0, kept: 0, prefixed: 0 };
		const plainKeys = new Set(plain.entries.map((e) => `${e.key}/${e.tcode}`));
		for (const { sent, message } of forwarded) {
			for (const key of own.map(fmtKey)) {
				expect(get(message, key)).toEqual(required(get(plain, key), key));
				expect(message.entries.filter((e) => e.key === key).length).toBe(1);
			}
			const expected: FixtureEntry[] = [];
			for (const e of sent) {
				if (own.map(fmtKey).includes(e.key)) fate.replaced++;
				else if (
					dropped.some(
						(d) => fmtKey(d.key) === e.key && d.tcode === Number(e.tcode),
					)
				)
					fate.dropped++;
				else if (e.key === TRACE && Array.isArray(e.value)) fate.prefixed++;
				else {
					expected.push(e);
					fate.kept++;
				}
			}
			// Nothing else is new, and nothing that should be there is missing.
			expect(
				message.entries.filter((e) => !plainKeys.has(`${e.key}/${e.tcode}`)),
			).toEqual(expect.arrayContaining(expected));
			expect(message.entries.length).toBe(
				plain.entries.length + expected.length,
			);
		}
		expect(fate).toEqual({ replaced: 4, dropped: 1, kept: 4, prefixed: 1 });
	});

	test("the boolean 0xff0017 is not dropped: it still gives a snapshot", () => {
		const snapshots = of("snapshot");
		expect(snapshots.length).toBe(2);
		for (const { request, push } of snapshots) {
			const flag = required(
				findEntry(request.entries, sys("SYS_SNAPSHOT")),
				"SYS_SNAPSHOT",
			);
			expect(
				dropped.some(
					(d) => fmtKey(d.key) === flag.key && d.tcode === Number(flag.tcode),
				),
			).toBe(false);
			// Three rows were there; a push for one change holds one row.
			const rows = findEntry(required(push ?? undefined, "push").entries, ROWS);
			expect(rowCount(required(rows, "rows"))).toBe(3);
		}
	});

	test("a client's trace entries stay in front", () => {
		const forged = required(
			forwarded.find((f) => f.forged === "trace, string array"),
			"forged trace",
		).message;
		expect(trace(forged)).toEqual(["forged-trace", ...trace(plain)]);
	});
});
