// cspell:ignore noromon
// What WinBox 4.5 sends to a RoMON agent, and when a router ends a link that
// is left alone, on 7.25.3.
//
// Schema under test: romon-relay in profiles/winbox-ipc/mproxy.yaml (agent-login,
// winbox-client, by-agent sweep and idle-after-120) and romon-neighbors-127-4
// in gui-handlers.yaml. The records are
// fixtures/winbox-ipc/7.25.3-romon-winbox4.jsonl.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
	type FixtureEntry,
	findEntry as findByName,
	fmtKey,
	loadYamlDoc,
	repoPath,
	required,
} from "./m2-replay";

interface Message {
	entries: FixtureEntry[];
}
type Row =
	| { kind: "agent-login"; case: string; user: string; refused: string | null }
	| { kind: "connect"; case: string; request: Message; reply: Message }
	| ({ kind: "neighbors"; dir: "c2s" | "s2c"; tMs: number } & Message)
	| {
			kind: "sweep";
			"closed by": string;
			"since target data s": number;
			"after the sweep before s": number | null;
	  }
	| {
			kind: "idle-after-120";
			on: "link";
			case: string;
			"closed by": string;
			"since agent data s": number;
			"since target data s": number;
	  }
	| {
			kind: "idle-after-120";
			on: "direct session";
			case: string;
			"closed by the router after s": number | null;
			"watched s": number;
	  };
const rows: Row[] = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-romon-winbox4.jsonl"),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.slice(1)
	.map((l) => JSON.parse(l));
const ofKind = <K extends Row["kind"]>(kind: K) =>
	rows.filter((r): r is Extract<Row, { kind: K }> => r.kind === kind);

const relay = loadYamlDoc<{
	"romon-relay": {
		"agent-login": { option: string; "without-romon-policy": string };
		connect: { command: number };
		"winbox-client": { "connect-keys": number[]; "key-6": boolean };
		"link-end": {
			"by-agent": {
				sweep: {
					"period-ms": { set: number; measured: [number, number] };
					"silent-ms": number;
				};
				"idle-after-120": {
					"idle-ms": number;
					measured: Record<"link-ms" | "direct-session-ms", [number, number]>;
				};
			};
		};
	};
}>("profiles/winbox-ipc/mproxy.yaml")["romon-relay"];
const { sweep, "idle-after-120": idle } = relay["link-end"]["by-agent"];
const findEntry = (entries: FixtureEntry[], key: number) =>
	findByName(entries, fmtKey(key));
const { set: period, measured: periodMeasured } = sweep["period-ms"];
const SYS = 0xff0000;
const isSys = (e: FixtureEntry) => Number(e.key) >= SYS;

describe("WinBox 4.5 and a RoMON agent", () => {
	test("logs in with the option; without the policy the login is refused", () => {
		const { option, "without-romon-policy": refusal } = relay["agent-login"];
		const logins = ofKind("agent-login").filter((r) => r.user.endsWith(option));
		const noPolicy = logins.filter((r) => r.user.includes("noromon"));
		expect(noPolicy.length).toBe(7);
		for (const r of noPolicy)
			expect(refusal).toContain(required(r.refused ?? undefined, "refusal"));
		const others = logins.filter((r) => !noPolicy.includes(r));
		expect(others.filter((r) => r.refused).map((r) => r.case)).toEqual([
			"E",
			"E",
			"E",
		]);
	});

	test("connects with the keys listed", () => {
		const wanted = relay["winbox-client"];
		const connects = ofKind("connect");
		expect(connects.length).toBe(9);
		for (const { request } of connects) {
			expect(findEntry(request.entries, 0xff0007)?.value).toBe(
				relay.connect.command,
			);
			expect(
				request.entries
					.filter((e) => !isSys(e))
					.map((e) => e.key)
					.toSorted(),
			).toEqual(wanted["connect-keys"].map(fmtKey).toSorted());
			expect(findEntry(request.entries, 0x000006)?.value).toBe(wanted["key-6"]);
			for (const key of [0x000007, 0x000008])
				expect(findEntry(request.entries, key)?.value).toBe("<redacted>");
		}
	});
});

describe("a link that is left alone", () => {
	test("ends at a sweep: silent for the limit, and less than a period more", () => {
		const swept = [
			...ofKind("sweep"),
			...ofKind("idle-after-120").filter(
				(r) => r.on === "link" && r["closed by"] === "agent",
			),
		];
		expect(swept.length).toBe(9);
		for (const r of swept) {
			if (!("since target data s" in r)) throw new Error("not a link");
			const ms = r["since target data s"] * 1000;
			expect(ms).toBeGreaterThanOrEqual(sweep["silent-ms"]);
			expect(ms).toBeLessThan(sweep["silent-ms"] + period);
		}
	});

	test("the period: a link opened 62 s after a sweep goes at the fourth", () => {
		const after = ofKind("sweep").flatMap(
			(r) => r["after the sweep before s"] ?? [],
		);
		expect(after.length).toBe(2);
		for (const s of after) {
			// The first sweep by which a link opened at 62 s is silent long enough.
			const sweeps = Math.ceil((62_000 + sweep["silent-ms"]) / period);
			expect(sweeps).toBe(4);
			expect(Math.round((s * 1000) / period)).toBe(sweeps);
			expect((s * 1000) / sweeps).toBeGreaterThanOrEqual(periodMeasured[0]);
			expect((s * 1000) / sweeps).toBeLessThanOrEqual(periodMeasured[1]);
		}
	});

	test("ends after `idle-ms` once the client spoke to [120], and only then", () => {
		const spokeTo120 = (name: string) =>
			/\[120\]|all three|other first/.test(name);
		const cases = ofKind("idle-after-120");
		expect(cases.filter((r) => spokeTo120(r.case)).length).toBe(6);
		for (const r of cases) {
			const spoke = spokeTo120(r.case);
			const [s, [low, high]] =
				r.on === "link"
					? [r["since agent data s"], idle.measured["link-ms"]]
					: [
							r["closed by the router after s"],
							idle.measured["direct-session-ms"],
						];
			if (r.on === "link")
				expect(r["closed by"]).toBe(spoke ? "target" : "agent");
			if (!spoke) {
				expect(s ?? r["watched s" as never]).toBeGreaterThan(
					idle["idle-ms"] / 1000 + 10,
				);
				continue;
			}
			const ms = Math.round((s ?? 0) * 1000);
			expect(ms).toBeGreaterThanOrEqual(low);
			expect(ms).toBeLessThanOrEqual(high);
			expect(ms - idle["idle-ms"]).toBeLessThan(100);
		}
	});
});

describe("the RoMON neighbor list, [127, 4]", () => {
	const handler = loadYamlDoc<{
		handlers: Record<
			string,
			{
				"sys-to": number[];
				query: Record<"open" | "get" | "close", { command: number }>;
				fields: {
					"namespace-user": Record<
						string,
						{ name: string | null; tcode: string }
					>;
				};
			}
		>;
	}>("profiles/winbox-ipc/gui-handlers.yaml").handlers["romon-neighbors-127-4"];
	const messages = ofKind("neighbors");

	test("is opened, and then read with the id of the reply", () => {
		if (!handler) throw new Error("no romon-neighbors-127-4");
		const command = (m: Message) => findEntry(m.entries, 0xff0007)?.value;
		const asked = messages.filter((m) => m.dir === "c2s");
		for (const m of asked)
			expect(findEntry(m.entries, 0xff0001)?.value).toEqual(handler["sys-to"]);
		expect(command(asked[0] as Message)).toBe(handler.query.open.command);
		const id = findEntry((messages[1] as Message).entries, 0xfe0001)?.value;
		const gets = asked.filter((m) => command(m) === handler.query.get.command);
		expect(gets.length).toBeGreaterThan(3);
		for (const m of gets)
			expect(findEntry(m.entries, 0xfe0001)?.value).toBe(id);
	});

	test("rows have the documented fields and types", () => {
		const TCODES: Record<string, string[]> = {
			bytes: ["0x31"],
			u32: ["0x8", "0x9"],
			bytes_array: ["0xb0"],
			string: ["0x21"],
			bool: ["0x0", "0x1"],
		};
		const fields = handler?.fields["namespace-user"] ?? {};
		const seen = messages
			.filter((m) => m.dir === "s2c")
			.flatMap(
				(m) =>
					(findEntry(m.entries, 0xfe0002)?.value ??
						[]) as unknown as FixtureEntry[][],
			)
			.filter((row) => row.some((e) => e.key === fmtKey(6)));
		expect(seen.length).toBeGreaterThan(1);
		for (const row of seen) {
			const user = row.filter((e) => Number(e.key) < 0xfe0000);
			expect(user.map((e) => Number(e.key)).toSorted((a, b) => a - b)).toEqual(
				Object.keys(fields).map(Number),
			);
			for (const e of user)
				expect(TCODES[fields[Number(e.key)]?.tcode ?? ""]).toContain(e.tcode);
		}
	});
});
