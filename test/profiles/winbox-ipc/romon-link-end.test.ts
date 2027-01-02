// How a RoMON link through an agent ends, and how many fit, on 7.25.3.
//
// Schema under test: romon-relay in profiles/winbox-ipc/mproxy.yaml, its
// link-end, slots and address-lists, and active-sessions-13-4 in
// gui-handlers.yaml. The records are
// fixtures/winbox-ipc/7.25.3-romon-link-end.jsonl.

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
	logouts: (Message & { afterMs: number })[];
}
/** Ms since the last new data of the target and of the agent on one link. */
type Ages = [target: number | null, agent: number | null];
type Row =
	| ({
			kind: "client-request";
			way: string;
			link: number;
			row: number;
			readAfter: Message;
	  } & Exchange)
	| ({ kind: "policy"; policies: string } & Exchange)
	| {
			kind: "session-row";
			group: string;
			groupRow: string;
			fields: Record<string, unknown>;
	  }
	| {
			kind: "agent-check";
			lab: number;
			by: string;
			at: string;
			time: string;
			ended: Ages[];
			kept: Ages[];
			"ended, new data and a later repeat"?: {
				new: number;
				repeat: number;
				"first copy": number;
				sequence: number;
				bytes: number;
			}[];
	  }
	| {
			kind: "eviction";
			case: string;
			answer: unknown;
			"ended in the end": { n: number };
			"left on the target": number;
	  }
	| {
			kind: "early-reply";
			"excerpt ends at ms": number;
			"answered after ms": number;
			reply: Message;
			"stream, ms from the request": string[];
			"requests to it": {
				id: string;
				"sent, ms after the reply": number;
				outcome: string;
				"after ms": number | null;
			}[];
	  }
	| {
			kind: "slots";
			lab: number;
			case: string;
			"last that worked": Probe;
			"first that failed": Probe;
			"logins that ended links"?: number;
			"none worked after a failure": boolean;
	  }
	| {
			kind: "address-list";
			case: string;
			service: string;
			user: string;
			relayed: string;
			read: string;
			direct: string;
	  };

/** What the router listed right before a direct login, and how that went. */
interface Probe {
	"links on the target": number;
	"other sessions": number;
	"direct login": string;
}

interface Limit {
	"silent-ms": number;
	measured: { "kept-up-to-ms": number; "ended-from-ms": number };
}
const relay = loadYamlDoc<{
	"romon-relay": {
		"address-lists": { "did-not-stop-links": string[] };
		"early-reply": {
			"after-accept-ms": number;
			"missing-key": number;
			"low-byte": number;
			"first-message-tag": number;
			"works-later-with": number;
		};
		"link-end": {
			command: number;
			"messages-to": { opener: number };
			"by-client": {
				command: number;
				args: { key: number }[];
				reply: null;
				"policy-tried": {
					base: string[];
					enough: string;
					"errno-otherwise": number;
				};
			};
			"not-ended-by": {
				requests: { command: number; "sys-to": string; id: string }[];
			};
			"by-agent": {
				sweep: Limit & {
					"period-ms": { set: number; measured: [number, number] };
				};
				full: Limit;
			};
		};
		"link-scope": { errno: number };
		slots: { sessions: number };
	};
}>("profiles/winbox-ipc/mproxy.yaml")["romon-relay"];
const { "by-client": byClient, "by-agent": byAgent } = relay["link-end"];

const rows: Row[] = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-romon-link-end.jsonl"),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.slice(1)
	.map((l) => JSON.parse(l));
const of = <K extends Row["kind"]>(kind: K) =>
	rows.filter((r): r is Extract<Row, { kind: K }> => r.kind === kind);
const [SYS_TO, SYS_FROM, SYS_REQID, SYS_CMD, SYS_ERRNO] = [
	"0xff0001",
	"0xff0002",
	"0xff0006",
	"0xff0007",
	"0xff0008",
];
const get = (m: Message | null, key: string) =>
	m ? findEntry(m.entries, key)?.value : undefined;
const SYS_REPLYEXP = "0xff0005";
const STD_ID = "0xfe0001";
const rowKey = fmtKey(byClient.args[0]?.key ?? 0);

/** The link ended, and the only answer was its logout. */
function expectEnded(x: Exchange, link: number): void {
	expect(x.reply).toBe(byClient.reply);
	expect(x.logouts.length).toBe(relay["link-end"]["messages-to"].opener);
	expect(x.logouts[0]?.afterMs).toBeLessThan(5);
	for (const l of x.logouts) {
		expect(get(l, SYS_CMD)).toBe(relay["link-end"].command);
		expect((get(l, SYS_FROM) as number[])[1]).toBe(link);
	}
}

describe("romon-relay link-end by-client", () => {
	const requests = of("client-request");
	const removes = (r: (typeof requests)[number]) =>
		get(r.request, SYS_CMD) === byClient.command &&
		(get(r.request, SYS_TO) as number[]).length === 4;

	test("removing the link's own row ends it, without a reply", () => {
		const [r, ...more] = requests.filter(removes);
		expect(more).toEqual([]);
		const own = required(r, "the removal");
		expect(get(own.request, SYS_TO)).toEqual([2, own.link, 13, 4]);
		expect(get(own.request, rowKey)).toBe(own.row);
		expectEnded(own, own.link);
		expect(get(own.readAfter, SYS_ERRNO)).toBe(relay["link-scope"].errno);
	});

	test("each listed other request leaves the link open", () => {
		const others = requests.filter((r) => !removes(r));
		const tried = others.map((r) => {
			const id = get(r.request, SYS_REQID);
			const variant = id === undefined ? "absent" : id === 0 ? "zero" : "set";
			// SYS_REPLYEXP, as each variant had it.
			const flags = r.request.entries.filter((e) => e.key === SYS_REPLYEXP);
			expect(flags.map((e) => e.value)).toEqual(
				{ set: [true], zero: [true, false], absent: [] }[variant],
			);
			const to = (get(r.request, SYS_TO) as number[]).map((x) =>
				x === r.link ? "link" : x === 0xff0003 ? "0xff0003" : x,
			);
			return {
				command: get(r.request, SYS_CMD) as number,
				"sys-to": `[${to.join(", ")}]`,
				id: variant,
			};
		});
		const { requests: listed } = relay["link-end"]["not-ended-by"];
		const key = (x: (typeof listed)[number]) => JSON.stringify(x);
		expect(tried.map(key).sort()).toEqual(listed.map(key).sort());
		expect(new Set(tried.map(key)).size).toBe(8);
		for (const r of others) {
			expect(r.logouts).toEqual([]);
			expect(get(r.readAfter, SYS_ERRNO)).toBeUndefined();
			expect(get(r.readAfter, SYS_FROM)).toEqual([2, r.link, 24, 2]);
			if ((get(r.request, SYS_TO) as number[]).length === 1)
				expect(get(r.request, rowKey)).toBe(r.link);
		}
	});

	test("of the single policies only the listed one is enough", () => {
		const { base, enough, "errno-otherwise": errno } = byClient["policy-tried"];
		const tried = of("policy").map((p) => ({
			...p,
			added: p.policies.split(",").filter((x) => !base.includes(x)),
		}));
		// The base alone, 15 more one at a time, and the read group's own.
		expect(tried.map((p) => p.added.length).sort((a, b) => a - b)).toEqual([
			0,
			...Array(15).fill(1),
			12,
		]);
		expect(new Set(tried.map((p) => p.policies)).size).toBe(17);
		for (const p of tried) {
			for (const x of base) expect(p.policies.split(",")).toContain(x);
			if (p.added.includes(enough))
				expectEnded(p, (get(p.request, SYS_TO) as number[])[1] ?? 0);
			else {
				expect(get(p.reply, SYS_ERRNO)).toBe(errno);
				expect(p.logouts).toEqual([]);
			}
		}
		expect(tried.map((p) => p.added)).toContainEqual([enough]);
	});
});

describe("romon-relay link-end by-agent", () => {
	const checks = of("agent-check");
	const targetAges = (of: Ages[]) =>
		of.flatMap(([target]) => (target === null ? [] : [target]));

	for (const [name, limit, count] of [
		["sweep", byAgent.sweep, 105],
		["login to a full agent", byAgent.full, 1049],
	] as const)
		test(`${name}: links silent for ${limit["silent-ms"]} ms end, others stay`, () => {
			const own = checks.filter((c) => c.lab === 1 && c.by === name);
			const ended = targetAges(own.flatMap((c) => c.ended));
			const kept = targetAges(own.flatMap((c) => c.kept));
			expect(ended.length).toBe(count);
			expect(Math.min(...ended)).toBe(limit.measured["ended-from-ms"]);
			expect(Math.max(...kept)).toBe(limit.measured["kept-up-to-ms"]);
			expect(limit["silent-ms"]).toBeGreaterThan(Math.max(...kept));
			expect(limit["silent-ms"]).toBeLessThan(Math.min(...ended));
		});

	test("a second lab gives the same limit for a full agent, to 10 ms", () => {
		const own = checks.filter((c) => c.lab === 2);
		expect(own.map((c) => c.by)).toEqual(
			Array(6).fill("login to a full agent"),
		);
		const ended = targetAges(own.flatMap((c) => c.ended));
		const kept = targetAges(own.flatMap((c) => c.kept));
		expect([ended.length, kept.length]).toEqual([914, 169]);
		const silent = byAgent.full["silent-ms"];
		expect(Math.min(...ended)).toBeGreaterThan(silent);
		expect(Math.max(...kept)).toBeLessThan(silent + 10);
	});

	test("the sweeps seen lie 3, 24, 3 and 3 periods apart", () => {
		const { set, measured } = byAgent.sweep["period-ms"];
		const at = checks
			.filter((c) => c.by === "sweep" && !c.time.startsWith("computed"))
			.map((c) => Date.parse(`2026-12-30T${c.at}Z`));
		const gaps = at.slice(1).map((t, i) => t - (at[i] ?? 0));
		expect(gaps.map((g) => Math.round(g / set))).toEqual([3, 24, 3, 3]);
		// All are threes, so this capture alone fits 180 s as well. That it is
		// 60 s is in romon-winbox4.test.ts.
		for (const g of gaps) {
			const each = g / Math.round(g / set);
			expect(each).toBeGreaterThanOrEqual(measured[0]);
			expect(each).toBeLessThanOrEqual(measured[1]);
		}
	});

	test("what the agent sent does not decide it", () => {
		const sweeps = checks.filter((c) => c.by === "sweep");
		const silent = byAgent.sweep["silent-ms"];
		const agentAges = (of: Ages[]) =>
			of.flatMap(([, agent]) => (agent === null ? [] : [agent]));
		// Links ended although the agent had sent data within the limit,
		const ended = agentAges(sweeps.flatMap((c) => c.ended));
		expect(ended.filter((ms) => ms < silent).length).toBe(68);
		// and stayed although it had not.
		const kept = agentAges(sweeps.flatMap((c) => c.kept));
		expect(Math.max(...kept)).toBeGreaterThan(silent);
	});

	test("data the target sent again does not keep a link", () => {
		const repeats = checks
			.filter((c) => c.by === "login to a full agent")
			.flatMap((c) => c["ended, new data and a later repeat"] ?? []);
		const silent = byAgent.full["silent-ms"];
		expect(repeats.filter((x) => x.repeat < silent).length).toBe(58);
		for (const x of repeats) {
			expect(x.new).toBeGreaterThan(silent);
			expect(x["first copy"]).toBeGreaterThanOrEqual(x.new);
			expect(x.repeat).toBeLessThanOrEqual(x.new);
			expect(x.bytes).toBeGreaterThan(0);
		}
	});

	// The refused logins are not in the capture, so the ages are those at the
	// connect right before; how much later the login came was not measured.
	test("before two refused logins no link had been silent for long enough", () => {
		const refused = checks.filter((c) => c.by.startsWith("refused"));
		expect(refused.map((c) => Math.max(...targetAges(c.kept)))).toEqual([
			1446, 1015,
		]);
		for (const c of refused) {
			expect(c.time).toStartWith("the answer to the last connect");
			expect(c.ended).toEqual([]);
			expect(c.kept.length).toBeGreaterThanOrEqual(relay.slots.sessions);
			expect(Math.max(...targetAges(c.kept))).toBeLessThan(
				byAgent.full["silent-ms"],
			);
		}
	});
});

describe("romon-relay slots", () => {
	test("the last direct login that works is the session that fills it", () => {
		const { sessions } = relay.slots;
		const [agent, target, ...more] = of("slots").filter((s) => s.lab === 3);
		expect(more).toEqual([]);
		for (const [name, on] of [
			["agent", required(agent, "agent")],
			["target", required(target, "target")],
		] as const) {
			expect(on.case).toContain(`to the ${name}`);
			const [last, first] = [on["last that worked"], on["first that failed"]];
			const others = (p: Probe) =>
				p["links on the target"] + p["other sessions"];
			expect([others(last), last["direct login"]]).toEqual([
				sessions - 1,
				"open",
			]);
			expect(others(first)).toBe(sessions);
			expect(first["direct login"]).toMatch(/socket closed/);
			expect(on["none worked after a failure"]).toBe(true);
		}
	});

	test("a later run agrees, and no login there ended a link", () => {
		const [agent, target, ...more] = of("slots").filter((s) => s.lab === 5);
		expect(more).toEqual([]);
		const full = relay.slots.sessions;
		for (const [name, on, links] of [
			["agent", required(agent, "agent"), full - 2],
			["target", required(target, "target"), full - 1],
		] as const) {
			expect(on.case).toContain(`to the ${name}`);
			// The agent also has the session that opened the links.
			const others = full - 1 - links;
			expect(on["last that worked"]).toMatchObject({
				"links on the target": links,
				"other sessions": others,
				"direct login": "open",
				"links it ended": 0,
			});
			expect(on["first that failed"]).toMatchObject({
				"links on the target": links + 1,
				"other sessions": others,
				"direct login": expect.stringMatching(/socket closed/),
				"links it ended": 0,
			});
			expect(on["none worked after a failure"]).toBe(true);
			expect(on["logins that ended links"]).toBe(0);
		}
	});

	test("only a direct login to the agent makes a full router end links", () => {
		const triggers = of("eviction");
		expect(triggers.length).toBe(10);
		expect(new Set(triggers.map((s) => s.case)).size).toBe(5);
		for (const s of triggers) {
			const toAgent = s.case.startsWith("a direct login to the agent");
			expect(s["ended in the end"].n).toBe(toAgent ? 120 : 0);
			expect(s["left on the target"] === 0).toBe(toAgent);
			if (toAgent) expect(s.answer).toBe("open");
			if (s.case === "a direct login to the target")
				expect(s.answer).toMatch(/socket closed/);
		}
	});
});

describe("romon-relay address-lists", () => {
	test("a list that stops a direct login does not stop one through the agent", () => {
		const cases = of("address-list");
		for (const c of cases) expect([c.relayed, c.read]).toEqual(["open", "ok"]);
		const seen = cases.map((c) => [c.case, c.service, c.user, c.direct]);
		const lists = [
			["another network", "203.0.113.0/24", "refused"],
			["the client's network", "10.0.2.0/24", "open"],
			["any IPv4", "0.0.0.0/0", "open"],
			["any IPv6", "::/0", "open"],
		] as const;
		expect(seen).toEqual([
			["control", "", "", "open"],
			...lists.map(([n, list, d]) => [`service: ${n}`, list, "", d]),
			...lists.map(([n, list, d]) => [`user: ${n}`, "", list, d]),
			["control again", "", "", "open"],
		]);
		// The two settings, by their names in the YAML.
		expect(relay["address-lists"]["did-not-stop-links"]).toEqual([
			"/ip/service winbox available-from",
			"/user address",
		]);
	});
});

describe("romon-relay early-reply", () => {
	const early = relay["early-reply"];
	const cases = of("early-reply");
	const steps = (c: (typeof cases)[number]) =>
		c["stream, ms from the request"].map((s) => {
			const [ms, by, type, , framing] = s.split(" ");
			return { ms: Number(ms), by, type, framing };
		});

	test("every segment is in order and inside its excerpt", () => {
		for (const c of cases) {
			for (const s of c["stream, ms from the request"])
				expect(s).toMatch(
					/^-?\d+ (agent|target) (connect|accept|close|reset|data \d+B [0-9a-f]{2})$/,
				);
			const times = steps(c).map((s) => s.ms);
			expect(times.length).toBeGreaterThan(0);
			expect(times).toEqual([...times].sort((a, b) => a - b));
			// The excerpt starts 1 ms early, for the jitter of the clocks.
			expect(times[0]).toBeGreaterThanOrEqual(-1);
			expect(times.at(-1)).toBeLessThanOrEqual(c["excerpt ends at ms"]);
		}
	});

	test("the reply comes before the target has answered the login", () => {
		expect(cases.length).toBe(5);
		for (const c of cases) {
			expect(get(c.reply, fmtKey(early["missing-key"]))).toBeUndefined();
			expect(get(c.reply, SYS_ERRNO)).toBeUndefined();
			expect((get(c.reply, STD_ID) as number) & 0xff).toBe(early["low-byte"]);
			const at = c["answered after ms"];
			const accept = required(
				steps(c).find((s) => s.by === "target" && s.type === "accept"),
				"accept",
			);
			// The agent had sent its login message, in the usual framing.
			const login = required(
				steps(c).find((s) => s.by === "agent" && s.type === "data"),
				"login",
			);
			expect(Number(`0x${login.framing}`)).toBe(early["first-message-tag"]);
			expect(login.ms).toBeGreaterThan(accept.ms);
			expect(login.ms).toBeLessThan(at);
			expect(Math.abs(at - accept.ms - early["after-accept-ms"])).toBeLessThan(
				10,
			);
			const answers = steps(c).filter(
				(s) => s.by === "target" && s.type === "data",
			);
			for (const a of answers) expect(a.ms).toBeGreaterThan(at);
		}
		// In four the login ran on, after the target had accepted once more.
		const later = cases.filter((c) => {
			const own = steps(c).filter((s) => s.by === "target");
			const answer = own.findIndex((s) => s.type === "data");
			if (answer < 0) return false;
			const before = own.slice(0, answer);
			expect(before.map((s) => s.type)).toEqual(["accept", "accept"]);
			const [again, answered] = [before[1]?.ms ?? 0, own[answer]?.ms ?? 0];
			expect(Math.abs(again - 1010)).toBeLessThan(20);
			expect(answered).toBeGreaterThan(again);
			return true;
		});
		expect(later.length).toBe(4);
	});

	test("the link tried worked later, with the other low byte only", () => {
		const [tried, ...more] = cases.filter(
			(c) => c["requests to it"].length > 0,
		);
		expect(more).toEqual([]);
		const own = required(tried, "link tried");
		const given = get(own.reply, STD_ID) as number;
		const other = ((given & ~0xff) | early["works-later-with"]) >>> 0;
		const seen = own["requests to it"].map((x) => [
			Number(x.id),
			Math.round(x["sent, ms after the reply"] / 1000),
			x.outcome,
		]);
		expect(seen).toEqual([
			[given, 0, "no answer"],
			[given, 5, "no answer"],
			[other, 8, "ok"],
		]);
		const took = own["requests to it"].map((x) => x["after ms"]);
		expect(took.slice(0, 2)).toEqual([null, null]);
		expect(took[2]).toBeWithin(0, 3000);
	});
});

describe("active-sessions-13-4 rows by group", () => {
	const fields = loadYamlDoc<{
		handlers: Record<
			string,
			{ fields: { "namespace-user": Record<string, { name: string }> } }
		>;
	}>("profiles/winbox-ipc/gui-handlers.yaml").handlers["active-sessions-13-4"];
	const keyOf = (name: string) => {
		const own = required(fields, "handler").fields["namespace-user"];
		const hit = Object.entries(own).find(([, f]) => f.name === name);
		return fmtKey(Number(required(hit, name)[0]));
	};

	test("the group field is the row of the user's group", () => {
		const seen = new Map<string, Set<unknown>>();
		for (const { group, groupRow, fields: f } of of("session-row")) {
			const id = Number.parseInt(groupRow.slice(1), 16);
			expect(f[keyOf("group")]).toBe(id);
			seen.set(group, (seen.get(group) ?? new Set()).add(f[keyOf("type")]));
		}
		expect(Object.fromEntries([...seen].map(([g, v]) => [g, [...v]]))).toEqual({
			read: [0],
			full: [2],
			"lab-read-only": [0],
		});
	});
});
