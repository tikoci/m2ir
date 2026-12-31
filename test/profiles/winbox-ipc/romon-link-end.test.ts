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
			"ended, new data and a later repeat"?: [fresh: number, repeat: number][];
	  }
	| {
			kind: "eviction";
			case: string;
			answer: unknown;
			"ended in the end": { n: number };
			"left on the target": number;
	  }
	| {
			kind: "slots";
			case: string;
			"last that worked": Probe;
			"first that failed": Probe;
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
		"link-end": {
			command: number;
			"messages-to": { opener: number };
			"by-client": {
				command: number;
				args: { key: number }[];
				reply: null;
				policy: string;
				"errno-without-policy": number;
			};
			"not-ended-by": {
				requests: { command: number; "sys-to": string; id: string }[];
			};
			"by-agent": { sweep: Limit & { "period-ms": number }; full: Limit };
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
			const to = (get(r.request, SYS_TO) as number[]).map((x) =>
				x === r.link ? "link" : x === 0xff0003 ? "0xff0003" : x,
			);
			return {
				command: get(r.request, SYS_CMD) as number,
				"sys-to": `[${to.join(", ")}]`,
				id: id === undefined ? "absent" : id === 0 ? "zero" : "set",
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
		const tried = of("policy");
		// Read and winbox, 15 more one at a time, and the read group's own.
		expect(tried.length).toBe(17);
		expect(new Set(tried.map((p) => p.policies)).size).toBe(17);
		const enough: string[] = [];
		for (const p of tried) {
			const link = (get(p.request, SYS_TO) as number[])[1] ?? 0;
			if (p.policies.split(",").includes(byClient.policy)) {
				expectEnded(p, link);
				enough.push(p.policies);
			} else {
				expect(get(p.reply, SYS_ERRNO)).toBe(byClient["errno-without-policy"]);
				expect(p.logouts).toEqual([]);
			}
		}
		expect(enough).toContain(`read,winbox,${byClient.policy}`);
		expect(enough.length).toBe(2);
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

	test("the sweeps seen lie whole periods apart", () => {
		const period = byAgent.sweep["period-ms"];
		const at = checks
			.filter((c) => c.by === "sweep" && !c.time.startsWith("computed"))
			.map((c) => Date.parse(`2026-12-30T${c.at}Z`));
		expect(at.length).toBe(5);
		for (const t of at.slice(1)) {
			const periods = (t - (at[0] ?? 0)) / period;
			expect(Math.round(periods)).toBeGreaterThan(0);
			expect(Math.abs(periods - Math.round(periods)) * period).toBeLessThan(50);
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
		expect(repeats.filter(([, again]) => again < silent).length).toBe(58);
		for (const [fresh] of repeats) expect(fresh).toBeGreaterThan(silent);
	});

	test("a login is refused when no link is silent for long enough", () => {
		const refused = checks.filter((c) => c.by.startsWith("refused"));
		expect(refused.length).toBe(2);
		for (const c of refused) {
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
		const [agent, target, ...more] = of("slots");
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
		expect(cases.length).toBe(10);
		for (const c of cases) expect([c.relayed, c.read]).toEqual(["open", "ok"]);
		// The setting each case changed, by its name in the YAML.
		const settings = {
			service: "/ip/service winbox available-from",
			user: "/user address",
		};
		const refused = cases
			.filter((c) => c.direct !== "open")
			.map((c) => {
				const [set, ...more] = (["service", "user"] as const).filter(
					(k) => c[k],
				);
				expect(more).toEqual([]);
				const key = required(set, `a setting in ${c.case}`);
				expect(c.case).toBe(`${key}: another network`);
				expect(c[key]).toBe("203.0.113.0/24");
				return settings[key];
			});
		expect(refused.sort()).toEqual(
			[...relay["address-lists"]["did-not-stop-links"]].sort(),
		);
		// Both controls without a list let the direct login in.
		const open = cases.filter((c) => !c.service && !c.user);
		expect(open.map((c) => [c.case, c.direct])).toEqual([
			["control", "open"],
			["control again", "open"],
		]);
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
