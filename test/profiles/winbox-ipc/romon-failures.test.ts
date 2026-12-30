// How a RoMON link through an agent fails, on 7.25.3.
//
// Schema under test: romon-relay in profiles/winbox-ipc/mproxy.yaml, its
// failures, link-scope and link-end. The messages are
// fixtures/winbox-ipc/7.25.3-romon-failures.jsonl.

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
type Logout = Message & { session: string; afterMs: number };
interface Exchange {
	request: Message;
	reply: Message | null;
}
type Row =
	| ({
			kind: "connect-failure";
			cause: string;
			afterMs: number;
			logouts: Logout[];
	  } & Exchange)
	| ({
			kind: "break";
			cause: string;
			openedBy: string;
			answeredAfterMs: number | null;
			logouts: Logout[];
	  } & Exchange)
	| ({ kind: "dead-link"; cause: string; afterMs: number } & Exchange)
	| {
			kind: "idle-end";
			openedBy: string;
			lastAnswer: Message;
			logouts: Logout[];
	  }
	| ({ kind: "low-byte"; opened: number; used: number } & Exchange);

const relay = loadYamlDoc<{
	"romon-relay": {
		connect: {
			args: { key: number; name: string | null; credential?: boolean }[];
		};
		failures: {
			rows: {
				cause: string;
				errno: number;
				errstr: string | null;
				"after-ms": number;
				logout: boolean;
			}[];
			"no-failure": string[];
		};
		errors: { errno: number; name: string; errstr: string | null }[];
		"link-scope": { errno: number; "missing-keys": number[] };
		"link-end": {
			command: number;
			"messages-to": { opener: number; "other-session": number };
			"lost-target": { "waiting-message-ms": number; "idle-ms": number };
		};
	};
}>("profiles/winbox-ipc/mproxy.yaml")["romon-relay"];
const sysKeys = loadYamlDoc<{
	keys: Record<string, { "canonical-name": string }>;
}>("profiles/winbox-ipc/sys-keys.yaml").keys;

const rows: Row[] = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-romon-failures.jsonl"),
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
const get = (m: Message | null, key: string) =>
	m ? findEntry(m.entries, key)?.value : undefined;
const errno = (m: Message | null) => get(m, sys("SYS_ERRNO"));
const linkEnd = relay["link-end"];
const lost = linkEnd["lost-target"];

/** One link's logouts, as the YAML describes them. */
function checkLogouts(logouts: Logout[], opener: string): void {
	const bySession = Map.groupBy(logouts, (l) => l.session);
	expect(bySession.size).toBeGreaterThan(1);
	for (const [session, own] of bySession) {
		const to = session === opener ? "opener" : "other-session";
		expect(own.length).toBe(linkEnd["messages-to"][to]);
		for (const m of own) {
			expect(get(m, sys("SYS_CMD"))).toBe(linkEnd.command);
			expect(get(m, sys("SYS_REQID"))).toBeUndefined();
		}
	}
	const links = logouts.map((m) => (get(m, sys("SYS_FROM")) as number[])[1]);
	expect(new Set(links).size).toBe(1);
}

describe("romon-relay failures", () => {
	const connects = of("connect-failure");

	test("each cause gives the listed error, text, time and logout", () => {
		const { rows: listed } = relay.failures;
		expect(listed.length).toBe(7);
		for (const f of listed) {
			const c = required(
				connects.find((x) => x.cause === f.cause),
				f.cause,
			);
			expect(errno(c.reply)).toBe(f.errno);
			expect(get(c.reply, sys("SYS_ERRSTR")) ?? null).toBe(f.errstr);
			expect(Math.abs(c.afterMs - f["after-ms"])).toBeLessThan(50);
			expect(c.logouts.length > 0).toBe(f.logout);
			// The error list has the same pair.
			expect(relay.errors.map((e) => [e.errno, e.errstr])).toContainEqual([
				f.errno,
				f.errstr,
			]);
		}
	});

	test("the causes listed as no failure open a link", () => {
		for (const cause of ["none", ...relay.failures["no-failure"]]) {
			const c = required(
				connects.find((x) => x.cause === cause),
				cause,
			);
			expect(errno(c.reply)).toBeUndefined();
			expect(get(c.reply, "0xfe0001")).toBeNumber();
		}
		expect(connects.length).toBe(
			relay.failures.rows.length + relay.failures["no-failure"].length + 1,
		);
	});

	test("a login the target refused logs out a link no reply gave", () => {
		const c = required(
			connects.find((x) => x.logouts.length),
			"a logout",
		);
		checkLogouts(c.logouts, "a");
		expect(get(c.reply, "0xfe0001")).toBeUndefined();
	});
});

describe("romon-relay lost links", () => {
	const LOST = [
		"target-link-down",
		"target-romon-off",
		"secret-on-target-only",
	];

	test("a waiting request ends the link after 5.7 s, without an answer", () => {
		const cases = of("break").filter((b) => LOST.includes(b.cause));
		expect(cases.map((b) => b.cause).sort()).toEqual([...LOST].sort());
		for (const b of cases) {
			expect(b.reply).toBeNull();
			checkLogouts(b.logouts, b.openedBy);
			for (const l of b.logouts)
				expect(Math.abs(l.afterMs - lost["waiting-message-ms"])).toBeLessThan(
					100,
				);
		}
	});

	test("an idle link ends 30 to 40 s after its last answer", () => {
		const [end, ...more] = of("idle-end");
		expect(more).toEqual([]);
		checkLogouts(end?.logouts ?? [], end?.openedBy ?? "");
		for (const l of end?.logouts ?? []) {
			expect(l.afterMs).toBeGreaterThan(lost["idle-ms"]);
			expect(l.afterMs).toBeLessThan(lost["idle-ms"] + 10_000);
		}
	});

	test("a break of 2 s only delays the answer", () => {
		const b = required(
			of("break").find((x) => x.cause === "target-link-down-for-2-s"),
			"short break",
		);
		const id = get(b.request, sys("SYS_REQID"));
		expect(id).toBeNumber();
		expect(get(b.reply, sys("SYS_REQID"))).toBe(id as number);
		const [to, from] = [sys("SYS_TO"), sys("SYS_FROM")];
		const path = get(b.request, to) as number[];
		// 0x6306, the link its connect opened.
		expect(path).toEqual([2, 25350, 24, 1]);
		expect(get(b.reply, from)).toEqual(path);
		const client = get(b.request, from) as number[];
		expect(client).toEqual([0, expect.any(Number)]);
		expect(get(b.reply, to)).toEqual(client);
		// The target's identity, which the request asked for.
		expect(get(b.reply, "0x00000c")).toBe("romon-target");
		expect(b.logouts).toEqual([]);
		expect(errno(b.reply)).toBeUndefined();
		expect(b.answeredAfterMs).toBeGreaterThan(2000);
		expect(b.answeredAfterMs).toBeLessThan(lost["waiting-message-ms"]);
	});

	test("RoMON off on the agent ends links at once", () => {
		const b = required(
			of("break").find((x) => x.cause === "agent-romon-off"),
			"agent off",
		);
		checkLogouts(b.logouts, b.openedBy);
		for (const l of b.logouts) expect(l.afterMs).toBeLessThan(10);
	});

	test("an ended link id is refused as one nobody has", () => {
		const dead = of("dead-link");
		expect(dead.length).toBe(8);
		for (const d of dead) {
			expect(errno(d.reply)).toBe(relay["link-scope"].errno);
			for (const k of relay["link-scope"]["missing-keys"])
				expect(get(d.reply, fmtKey(k))).toBeUndefined();
			expect(get(d.reply, sys("SYS_FROM"))).toEqual(
				get(d.request, sys("SYS_TO")) as number[],
			);
		}
	});

	test("another low byte gets no answer, and the link goes on", () => {
		const uses = of("low-byte");
		expect(uses.length).toBe(14);
		for (const u of uses) {
			expect(u.used >> 8).toBe(u.opened >> 8);
			expect(u.reply !== null).toBe(u.used === u.opened);
		}
	});

	test("the fixture holds no user name or password", () => {
		const hidden = relay.connect.args.filter(
			(a) => a.credential || a.name === "user",
		);
		expect(hidden.length).toBe(2);
		for (const { request } of of("connect-failure"))
			for (const a of hidden)
				expect(get(request, fmtKey(a.key))).toBe("<redacted>");
	});
});
