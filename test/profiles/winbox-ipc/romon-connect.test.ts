// Command 2001, the RoMON link through an agent router, on 7.25.3.
//
// Schema under test: romon-relay in profiles/winbox-ipc/mproxy.yaml. The
// messages are fixtures/winbox-ipc/7.25.3-romon-connect.jsonl: decoded
// entries, because the requests held credentials. Each connect dropped or
// changed one or two arguments, and a read through the link shows whether it
// works.
//
// Rule: the outcome of every case is predicted from the YAML's argument list,
// errors and framing table, then compared with what the router did.

import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import {
	type FixtureEntry,
	findEntry,
	fmtKey,
	fmtTcode,
	loadYamlDoc,
	repoPath,
	required,
} from "./m2-replay";

interface Arg {
	key: number;
	name: string | null;
	tcodes?: number[];
	size?: number;
	required?: boolean;
	credential?: boolean;
}
interface Relay {
	confidence: string;
	"versions-seen": string[];
	connect: {
		"sys-to": number[];
		command: number;
		args: Arg[];
		response: Arg[];
	};
	errors: { errno: number; name: string; errstr: string | null }[];
	"link-id": { formula: string; framing: Record<string, string> };
	"link-end": { command: number };
}
interface Message {
	tMs: number;
	entries: FixtureEntry[];
	source: string;
}
interface Connect {
	kind: "connect";
	case: string;
	session: string;
	request: Message;
	reply: Message;
	read?: Message;
	readReply?: Message | null;
	sessions?: { rows: number; relayed: number; newest: FixtureEntry[] };
}
interface LinkEnded {
	kind: "link-ended";
	session: string;
	message: Message;
}

const relay = loadYamlDoc<{ "romon-relay": Relay }>(
	"profiles/winbox-ipc/mproxy.yaml",
)["romon-relay"];
const errorNames = loadYamlDoc<{
	errors: Record<string, { "canonical-name": string }>;
}>("profiles/winbox-ipc/std-errors.yaml").errors;
const sysKeys = loadYamlDoc<{
	keys: Record<string, { "canonical-name": string }>;
}>("profiles/winbox-ipc/sys-keys.yaml").keys;

const [head, ...rows] = readFileSync(
	repoPath("fixtures/winbox-ipc/7.25.3-romon-connect.jsonl"),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.map((l) => JSON.parse(l));
const connects = rows.filter((r): r is Connect => r.kind === "connect");
const ended = rows.filter((r): r is LinkEnded => r.kind === "link-ended");

const sys = (name: string) => {
	const hit = Object.entries(sysKeys).find(
		([, k]) => k["canonical-name"] === name,
	);
	return fmtKey(Number(required(hit, name)[0]));
};
const get = (m: Message, key: string) => findEntry(m.entries, key)?.value;
const arg = (name: string) =>
	required(
		relay.connect.args.find((a) => a.name === name),
		name,
	);
const response = (name: string) =>
	required(
		relay.connect.response.find((a) => a.name === name),
		name,
	);
/** The argument is there, with a type and size the schema allows. */
function given(m: Message, a: Arg): boolean {
	const e = findEntry(m.entries, fmtKey(a.key));
	if (!e || !a.tcodes?.map(fmtTcode).includes(e.tcode)) return false;
	return a.size === undefined || String(e.value).length === 4 + 2 * a.size;
}
const afterReboot = (m: Message) => m.source.includes("supplement");
const linkOf = (c: Connect) =>
	get(c.reply, fmtKey(response("STD_ID").key)) as number | undefined;

describe("romon-relay connect", () => {
	test("schema is scoped to the fixture's version and its evidence exists", () => {
		expect(relay["versions-seen"]).toEqual([head.provenance.routeros_version]);
		expect(connects.length).toBe(47);
		const text = readFileSync(
			repoPath("profiles/winbox-ipc/mproxy.yaml"),
			"utf8",
		);
		for (const p of text.match(
			/(?:work|fixtures)\/[\w./-]+\.(?:jsonl?|yaml)/g,
		) ?? [])
			expect(existsSync(repoPath(p))).toBe(true);
		for (const e of relay.errors)
			expect(errorNames[String(e.errno)]?.["canonical-name"]).toBe(e.name);
	});

	test("every request goes to the relay's path with its command", () => {
		for (const { request } of connects) {
			expect(get(request, sys("SYS_TO"))).toEqual(relay.connect["sys-to"]);
			expect(get(request, sys("SYS_CMD"))).toBe(relay.connect.command);
		}
	});

	test("the arguments decide the outcome", () => {
		const [badTarget, badLogin] = ["bad destination or port", null].map((s) =>
			required(
				relay.errors.find((e) => e.errstr === s),
				String(s),
			),
		);
		const outcomes = { open: 0, dead: 0, refused: 0 };
		for (const c of connects) {
			// The values the router could not accept, whatever their type.
			const wrongValue = /^value-[78]-/.test(c.case);
			const [id, user] = ["romon-id", "user"].map((n) =>
				given(c.request, arg(n)),
			);
			// A usable link needs every required argument.
			const complete = relay.connect.args
				.filter((a) => a.required)
				.every((a) => given(c.request, a));
			// An optional argument was only ever sent with a type the schema lists.
			for (const a of relay.connect.args)
				if (!a.required && findEntry(c.request.entries, fmtKey(a.key)))
					expect(given(c.request, a)).toBe(true);
			const errno = get(c.reply, sys("SYS_ERRNO"));
			const errstr = get(c.reply, sys("SYS_ERRSTR")) ?? null;
			if (!id) {
				expect([errno, errstr]).toEqual([
					badTarget?.errno,
					badTarget?.errstr ?? null,
				]);
				outcomes.refused++;
			} else if (user && (!complete || wrongValue)) {
				expect([errno, errstr]).toEqual([badLogin?.errno, null]);
				outcomes.refused++;
			} else {
				expect(errno).toBeUndefined();
				expect(linkOf(c)).toBeNumber();
				expect(given(c.reply, response("logged-in"))).toBe(complete);
				expect(c.readReply !== null).toBe(complete);
				outcomes[complete ? "open" : "dead"]++;
			}
		}
		expect(outcomes).toEqual({ open: 14, dead: 11, refused: 22 });
	});

	test("both agent login forms get the same results", () => {
		const results = (session: string) =>
			connects
				.filter((c) => c.session === session)
				.map((c) => [
					c.case,
					get(c.reply, sys("SYS_ERRNO")) ?? null,
					(linkOf(c) ?? 0) & 0xff,
				])
				.filter(([name]) => name !== "no-user-6-false");
		expect(results("lab-agent").length).toBe(23);
		expect(results("lab-agent+r")).toEqual(results("lab-agent"));
	});
});

describe("romon-relay links", () => {
	const key6 = fmtKey(
		required(
			relay.connect.args.find((a) => a.name === null),
			"the unnamed argument",
		).key,
	);

	test("a link id is a counter and the framing tag", () => {
		expect(relay["link-id"].formula).toBe("counter << 8 | framing");
		const seen = new Set<string>();
		for (const c of connects) {
			const link = linkOf(c);
			if (link === undefined) continue;
			const framing = relay["link-id"].framing[String(link & 0xff)];
			const expected = given(c.request, arg("user"))
				? "with a user"
				: get(c.request, key6) === true
					? "key 6 true"
					: "key 6 false or absent";
			expect(framing).toContain(expected);
			seen.add(expected);
		}
		expect(seen.size).toBe(Object.keys(relay["link-id"].framing).length);
	});

	test("agent sessions and connects with a valid id share one counter", () => {
		// The supplement ran after a reboot of the agent.
		for (const run of [false, true]) {
			let counter = 0;
			let session = "";
			const inRun = connects.filter((c) => afterReboot(c.request) === run);
			expect(inRun.length).toBe(run ? 5 : 42);
			for (const c of inRun) {
				if (c.session !== session) counter++;
				session = c.session;
				if (given(c.request, arg("romon-id"))) counter++;
				const link = linkOf(c);
				if (link !== undefined) expect(link >> 8).toBe(counter);
			}
		}
	});

	test("requests through a link are routed by [2, link, path]", () => {
		let checked = 0;
		for (const c of connects) {
			if (!c.read) continue;
			const to = get(c.read, sys("SYS_TO")) as number[];
			expect(to.slice(0, 2)).toEqual([
				...relay.connect["sys-to"],
				linkOf(c) ?? -1,
			]);
			if (!c.readReply) continue;
			expect(get(c.readReply, sys("SYS_FROM"))).toEqual(to);
			checked++;
		}
		expect(checked).toBe(14);
	});

	test("three messages end a link; a timed-out one has no framing tag", () => {
		const opened = new Set(
			connects.filter((c) => !afterReboot(c.request)).map(linkOf),
		);
		expect(ended.some((e) => afterReboot(e.message))).toBe(false);
		const timedOut = new Set<number>();
		const loginRefused: number[] = [];
		expect(ended.length % 3).toBe(0);
		for (let i = 0; i < ended.length; i += 3) {
			const three = ended.slice(i, i + 3).map((e) => e.message);
			const from = three.map((m) => get(m, sys("SYS_FROM")) as number[]);
			const link = from[0]?.[1] ?? 0;
			expect(from).toEqual([
				[2, link],
				[0xff0003, link],
				[2, link],
			]);
			for (const m of three) {
				expect(get(m, sys("SYS_CMD"))).toBe(relay["link-end"].command);
				expect(get(m, sys("SYS_REQID"))).toBeUndefined();
			}
			expect(three.map((m) => get(m, sys("SYS_POLICY")))).toEqual([
				undefined,
				undefined,
				0xffffffff,
			]);
			// No reply ever named the link that ended.
			expect(opened.has(link)).toBe(false);
			if ((link & 0xff) === 0) timedOut.add(link >> 8);
			else loginRefused.push(link);
		}
		// A refused login takes the counter value its reply does not show.
		const expected: number[] = [];
		let counter = 0;
		let session = "";
		for (const c of connects.filter((x) => !afterReboot(x.request))) {
			if (c.session !== session) counter++;
			session = c.session;
			if (!given(c.request, arg("romon-id"))) continue;
			counter++;
			if (linkOf(c) === undefined) expected.push((counter << 8) | 6);
		}
		expect(expected.length).toBe(10);
		expect(loginRefused).toEqual(expected);
		const noUserKey6 = connects
			.map(linkOf)
			.filter((l) => l !== undefined && (l & 0xff) === 5)
			.map((l) => (l ?? 0) >> 8);
		expect(noUserKey6.length).toBe(6);
		expect([...timedOut]).toEqual(noUserKey6);
	});
});

describe("romon-relay consumer check", () => {
	test("an exchange comes out as named fields, credentials hidden", () => {
		const c = required(
			connects.find((x) => x.case === "full"),
			"full",
		);
		const say = (m: Message, args: Arg[]) =>
			Object.fromEntries(
				args.map((a) => [a.name ?? fmtKey(a.key), get(m, fmtKey(a.key))]),
			);
		const request = say(c.request, relay.connect.args);
		expect(request).toEqual({
			"romon-id": "hex:0249e8472cdd",
			user: "<redacted>",
			password: "<redacted>",
			"0x000006": true,
		});
		expect(say(c.reply, relay.connect.response)).toEqual({
			STD_ID: 518,
			"logged-in": true,
		});
	});

	test("the fixture holds no user name or password", () => {
		const hidden = relay.connect.args.filter(
			(a) => a.credential || a.name === "user",
		);
		expect(hidden.length).toBe(2);
		for (const { request } of connects)
			for (const a of hidden)
				expect([undefined, "<redacted>"]).toContain(
					get(request, fmtKey(a.key)) as string | undefined,
				);
		// The session row names the account too, in key 2.
		const listed = connects.flatMap((c) => (c.sessions ? [c.sessions] : []));
		for (const { newest } of listed)
			expect(findEntry(newest, "0x000002")?.value).toBe("<redacted>");
	});

	test("the target lists every logged-in link, and no other", () => {
		let [open, dead, checked] = [0, 0, 0];
		for (const c of connects.filter((x) => !afterReboot(x.request))) {
			if (linkOf(c) !== undefined)
				given(c.reply, response("logged-in")) ? open++ : dead++;
			if (!c.sessions) continue;
			expect(c.sessions.relayed).toBe(open);
			expect(findEntry(c.sessions.newest, "0x00000a")?.value).toBe(true);
			expect(findEntry(c.sessions.newest, "0x00000b")?.tcode).toBe("0x31");
			checked++;
			// The last list comes after dead links of both agent sessions.
			if (checked === 8) expect(dead).toBe(6);
		}
		expect(checked).toBe(8);
	});
});
