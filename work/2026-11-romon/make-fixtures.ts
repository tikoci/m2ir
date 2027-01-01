/**
 * Build the RoMON fixtures from this directory's committed evidence.
 *
 *   bun work/2026-11-romon/make-fixtures.ts
 *
 * Offline, and needs no raw capture. Each file is JSON lines: line 1 is the
 * provenance, each later line one record that names its source line. The tests
 * in test/profiles/romon/ and test/profiles/winbox-ipc/romon-*.test.ts
 * replay them against the YAML.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isLinkRefusal } from "./harness/refusal.ts";

const HERE = "work/2026-11-romon/proof";
const repo = join(import.meta.dir, "../..");

interface Entry {
	key: string;
	tcode: string;
	value: unknown;
}
interface Message {
	seq: number;
	session: string;
	direction: "tx" | "rx";
	path: number[];
	tMs: number;
	decode: { ok: true; entries: Entry[] };
	note?: string;
}

const text = (rel: string) => readFileSync(join(repo, HERE, rel), "utf8");
const jsonl = <T>(rel: string) =>
	text(rel)
		.trimEnd()
		.split("\n")
		.map((l, i) => ({
			...(JSON.parse(l) as T),
			source: `${HERE}/${rel}:${i + 1}`,
		}));
const write = (rel: string, provenance: object, records: object[]) => {
	const lines = [{ provenance }, ...records].map(
		(r) => `${JSON.stringify(r)}\n`,
	);
	writeFileSync(join(repo, rel), lines.join(""));
	console.log(rel, records.length, "records");
};

interface StreamFrame {
	seq: number;
	direction: "tx" | "rx";
	tMs: number;
	frameHex: string;
	source: string;
}
const streamFrame = ({
	seq,
	direction,
	tMs,
	frameHex,
	source,
}: StreamFrame) => ({
	seq,
	direction,
	tMs,
	frameHex,
	source,
});

const lab = {
	routeros_version: "7.25.3",
	lab: "two x86_64 CHRs on one socket link, RoMON secrets not set; MACs, ids and names are throwaway lab values",
};
mkdirSync(join(repo, "fixtures/romon"), { recursive: true });

// ── discovery frames, with the CLI row of the same step ──────────────────
const discovery = "r1-r2-header-discovery/step-r2-discovery.jsonl";
const run = JSON.parse(text("r1-r2-header-discovery/control-run.json")) as {
	cli: Record<string, Record<string, string>>;
};
write(
	"fixtures/romon/7.25.3-discovery.jsonl",
	{
		...lab,
		report: `${HERE}/r1-r2-header-discovery/report.yaml`,
		note: "whole Ethernet frames. cli is the /tool/romon/discover row the agent printed in that step",
	},
	jsonl<{ step: string; seq: number; direction: string; frameHex: string }>(
		discovery,
	).map(({ step, seq, direction, frameHex, source }) => ({
		step,
		seq,
		direction,
		frameHex,
		cli: run.cli[step],
		source,
	})),
);

// ── stream frames ────────────────────────────────────────────────────────
write(
	"fixtures/romon/7.25.3-streams.jsonl",
	{
		...lab,
		report: `${HERE}/d-pilot/report.yaml`,
		note: "whole Ethernet frames, but every payload byte after the second is written as 00. The first 10.5 s of each stream plus its closing frames; the 05 stream is complete. capture 2 is a later boot, in which neither RoMON id is an ether2 MAC",
	},
	jsonl<object>("d-pilot/step-d-stream-frames.jsonl"),
);
write(
	"fixtures/romon/7.25.3-first-payloads.jsonl",
	{
		...lab,
		report: `${HERE}/d-pilot/report.yaml`,
		note: "the first payload of a login stream and of a plaintext stream, whole. What `replaced` names was overwritten at the same length",
	},
	jsonl<object>("d-pilot/step-d-first-payloads.jsonl"),
);

// ── two hops ────────────────────────────────────────────────────────────
interface R4Frame extends StreamFrame {
	part: string;
	case: string;
	link: string;
}
const twoHops = JSON.parse(text("r4-forwarding/control-hops.json")) as {
	cases: Array<{ case: string; cli?: object[] }>;
};
write(
	"fixtures/romon/7.25.3-two-hops.jsonl",
	{
		...lab,
		lab: "three x86_64 CHRs in a row, agent ether2 - ether2 middle ether3 - ether2 target, RoMON secrets not set; MACs, ids and names are throwaway lab values",
		ids: {
			agent: "02:aa:00:00:00:01",
			middle: "02:bb:00:00:00:02",
			target: "02:cc:00:00:00:03",
		},
		costs: {
			"agent ether2": 111,
			"middle ether2": 222,
			"middle ether3": 333,
			"target ether2": 444,
		},
		discover: twoHops.cases[0]?.cli,
		report: `${HERE}/r4-forwarding/report.yaml`,
		note: "whole Ethernet frames of one /tool/romon/discover, each different one once, and of two /tool/romon/ping on the agent. l1 as the agent's end saw it, l2 as the target's, each with a clock of its own. `discover` is what the command printed",
	},
	jsonl<R4Frame>("r4-forwarding/step-r4-frames.jsonl")
		.filter((r) => r.part === "hops")
		.map((r) => ({ case: r.case, link: r.link, ...streamFrame(r) })),
);

// ── ports 1 and 3 ────────────────────────────────────────────────────────
write(
	"fixtures/romon/7.25.3-ping.jsonl",
	{
		...lab,
		report: `${HERE}/r5-ping/report.yaml`,
		note: "whole Ethernet frames of four /tool/romon/ping commands on the agent, with their answers. tMs counts from the first frame of each",
	},
	jsonl<{ case: string } & StreamFrame>("r5-ping/step-r5-frames.jsonl").map(
		(r) => ({ case: r.case, ...streamFrame(r) }),
	),
);
write(
	"fixtures/romon/7.25.3-ssh-stream.jsonl",
	{
		...lab,
		report: `${HERE}/s1-ssh/report.yaml`,
		note: "whole Ethernet frames of one /tool/romon/ssh with command=, from connect to close. Payload bytes are written as 00, but for the version line of each side",
	},
	jsonl<StreamFrame>("s1-ssh/step-s1-stream.jsonl").map(streamFrame),
);

// ── command 2001 ─────────────────────────────────────────────────────────
const CMD_ROMON_CONNECT = 2001;
const CMD_DISCONNECTED = 0xfe0014;
const [SYS_CMD, SYS_REQID] = ["0xff0007", "0xff0006"];
const IDENTITY = [24, 1];
const SESSIONS = [13, 4];
const get = (m: Message, key: string) =>
	m.decode.entries.find((e) => e.key === key)?.value;
const endsWith = (path: number[], tail: number[]) =>
	path.length > tail.length && path.slice(-tail.length).join() === tail.join();

const [ROWS, USER, BY_ROMON] = ["0xfe0002", "0x000002", "0x00000a"];
/** The target's session list: its size, and its newest row without the name. */
function sessionList(m: (Message & { source: string }) | undefined) {
	const rows = m?.decode.entries.find((e) => e.key === ROWS)?.value as
		| Entry[][]
		| undefined;
	if (!m || !rows) return {};
	return {
		sessions: {
			rows: rows.length,
			relayed: rows.filter((r) =>
				r.some((e) => e.key === BY_ROMON && e.value === true),
			).length,
			newest: rows
				.at(-1)
				?.map((e) => (e.key === USER ? { ...e, value: "<redacted>" } : e)),
			source: m.source,
		},
	};
}

const records: object[] = [];
for (const file of ["step-w1-plus-r", "step-w1-plain", "step-w1-supplement"]) {
	const all = jsonl<Message>(`w1-open-link/${file}.jsonl`);
	for (const login of new Set(all.map((m) => m.session))) {
		const rows = all.filter((m) => m.session === login);
		// The login form is what matters, not the name.
		const session = login.endsWith("+r") ? "name+r" : "name";
		const reply = (tx: Message) =>
			rows.find(
				(m) => m.direction === "rx" && get(m, SYS_REQID) === get(tx, SYS_REQID),
			);
		const slim = (m: (typeof rows)[number] | undefined) =>
			m ? { tMs: m.tMs, entries: m.decode.entries, source: m.source } : null;
		const connects = rows.filter(
			(m) => m.direction === "tx" && get(m, SYS_CMD) === CMD_ROMON_CONNECT,
		);
		connects.forEach((tx, i) => {
			const until = connects[i + 1]?.seq ?? Number.POSITIVE_INFINITY;
			const after = rows.filter(
				(m) => m.direction === "tx" && m.seq > tx.seq && m.seq < until,
			);
			const read = after.find((m) => endsWith(m.path, IDENTITY));
			const sessions = after.find((m) => endsWith(m.path, SESSIONS));
			records.push({
				kind: "connect",
				case: tx.note,
				session,
				request: slim(tx),
				reply: slim(reply(tx)),
				...(read ? { read: slim(read), readReply: slim(reply(read)) } : {}),
				...(sessions ? sessionList(reply(sessions)) : {}),
			});
		});
		for (const m of rows)
			if (m.direction === "rx" && get(m, SYS_CMD) === CMD_DISCONNECTED)
				records.push({ kind: "link-ended", session, message: slim(m) });
	}
}
write(
	"fixtures/winbox-ipc/7.25.3-romon-connect.jsonl",
	{
		...lab,
		report: `${HERE}/w1-open-link/report.yaml`,
		note: "decoded M2 entries, no plaintext hex: a request holds the target's user and password, which were redacted before anything was written. tMs counts from the start of the agent session. session is the form of the agent login. A null reply means no answer within 8 s",
	},
	records,
);

// ── frames of routers with secrets ───────────────────────────────────────
write(
	"fixtures/romon/7.25.3-secrets.jsonl",
	{
		...lab,
		lab: "two x86_64 CHRs on one socket link, RoMON secrets set and changed; MACs and ids are throwaway lab values",
		report: `${HERE}/r3-secrets/report.yaml`,
		note: "whole Ethernet frames, but the digest (26-41) and the body of a hello are written as zeros. key names the secret that fitted the digest, zero for none. A type 4 also has the first 42 bytes of the frame it answers; sender `ours` never occurs, but it may be the one answered",
	},
	jsonl<object>("r3-secrets/step-r3-auth-frames.jsonl"),
);

// ── requests through a link ──────────────────────────────────────────────
type Row = Message & { source: string };
const [SYS_TO, SYS_FROM] = ["0xff0001", "0xff0002"];
const [SYS_STATUS, SYS_ERRNO] = ["0xff0004", "0xff0008"];
const STATUS_ERROR = 2;
const CMD_NOTIFY = 0xfe000b;
const path = (m: Message, key: string) => get(m, key) as number[];
const same = (p: number[], q: number[]) =>
	p.length === q.length && p.every((x, i) => x === q[i]);
/** `from` is `to`, or the part of it that exists when a handler does not. */
const answers = (from: number[], to: number[]) =>
	same(from, to.slice(0, from.length));
const part = (m: Row | undefined) =>
	m ? { entries: m.decode.entries, source: m.source } : null;

function relayRecords(rel: string): object[] {
	const all = jsonl<Message>(rel) as Row[];
	const sent = (note: string) =>
		all.filter((m) => m.direction === "tx" && m.note === note);
	/** By request id and path; a refused link has only the path. */
	const reply = (tx: Row) => {
		const later = all.filter(
			(m) => m.direction === "rx" && m.session === tx.session && m.seq > tx.seq,
		);
		return (
			later.find(
				(m) =>
					get(m, SYS_REQID) === get(tx, SYS_REQID) &&
					answers(path(m, SYS_FROM), path(tx, SYS_TO)),
			) ?? later.find((m) => isLinkRefusal(m.decode.entries, path(tx, SYS_TO)))
		);
	};
	const exchange = (tx: Row) => ({ request: part(tx), reply: part(reply(tx)) });
	const opened = new Map<string, number[]>();
	for (const tx of all)
		if (tx.direction === "tx" && get(tx, SYS_CMD) === CMD_ROMON_CONNECT) {
			const answer = reply(tx);
			const link = answer && (get(answer, "0xfe0001") as number | undefined);
			if (link && tx.path.length === 1)
				opened.set(tx.session, [...(opened.get(tx.session) ?? []), link]);
		}
	const out: object[] = [];
	const notes = new Set(all.map((m) => m.note ?? ""));
	for (const note of notes) {
		if (!note.startsWith("S1 ")) continue;
		const requests = sent(note);
		out.push({
			kind: "same-request",
			case: note.slice(3),
			direct: requests.filter((m) => m.session === "direct").map(exchange),
			relayed: requests.filter((m) => m.session !== "direct").map(exchange)[0],
		});
	}
	for (const note of [
		"S2 add, relayed",
		"S3 target user read-only",
		"S3 agent user read-only",
		"S3 control, on the agent",
	])
		for (const tx of sent(note))
			out.push({ kind: "write", case: note.slice(3), ...exchange(tx) });
	for (const m of all)
		if (m.direction === "rx" && get(m, SYS_CMD) === CMD_NOTIFY)
			out.push({ kind: "push", message: part(m) });
	// A SUBSCRIBE with the boolean SYS_SNAPSHOT, and the first push it gave.
	for (const note of ["S4 link 1", "S4 link 2"])
		for (const tx of sent(note)) {
			const push = all.find(
				(m) =>
					m.seq > tx.seq &&
					m.session === tx.session &&
					get(m, SYS_CMD) === CMD_NOTIFY &&
					same(path(m, SYS_FROM), path(tx, SYS_TO)),
			);
			out.push({ kind: "snapshot", request: part(tx), push: part(push) });
		}
	const shared = sent("S6 shared id");
	if (shared.length)
		out.push({ kind: "shared-id", exchanges: shared.map(exchange) });
	// Every plain GET of the identity through a link, but for the steps above.
	for (const tx of all) {
		const to = get(tx, SYS_TO) as number[];
		if (
			tx.direction !== "tx" ||
			to.length !== 4 ||
			!endsWith(to, IDENTITY) ||
			/^S[168] /.test(tx.note ?? "")
		)
			continue;
		out.push({
			kind: "link-use",
			session: tx.session,
			openedBySession: opened.get(tx.session) ?? [],
			...exchange(tx),
		});
	}
	for (const tx of all) {
		const answer = tx.direction === "tx" ? reply(tx) : undefined;
		if (answer && get(answer, "0xff0009") === "timeout")
			out.push({
				kind: "connect-timeout",
				ms: Math.round(answer.tMs - tx.tMs),
				...exchange(tx),
			});
	}
	for (const tx of sent("S9 nested identity"))
		out.push({ kind: "nested", ...exchange(tx) });
	return out;
}
write(
	"fixtures/winbox-ipc/7.25.3-romon-relay.jsonl",
	{
		...lab,
		report: `${HERE}/w2-routing/report.yaml`,
		note: "decoded M2 entries. same-request: one request sent twice direct to the target and once through a link. link-use: a read of the target's identity through a link id, with the ids that session had opened. forwarded: the extra entries a client sent, and what the agent sent on over a plaintext link, read from the overlay. snapshot: a SUBSCRIBE with SYS_SNAPSHOT and the first push after it. A null reply means no answer",
	},
	[
		...relayRecords("w2-routing/step-w2.jsonl"),
		...relayRecords("w2-routing/step-w2-foreign-link.jsonl"),
		...jsonl<{
			forged: string;
			sent: Entry[];
			forwarded: { entries: Entry[] };
			source: string;
		}>("w2-routing/step-w2-forwarded-rerun.jsonl").map((r) => ({
			kind: "forwarded",
			forged: r.forged,
			sent: r.sent,
			message: { entries: r.forwarded.entries, source: r.source },
		})),
	],
);

// ── how streams end ──────────────────────────────────────────────────────
write(
	"fixtures/romon/7.25.3-stream-ends.jsonl",
	{
		...lab,
		report: `${HERE}/w3-failures/report.yaml`,
		note: "whole Ethernet frames from the agent's end, but every byte after the second of a segment's data is written as 00. In the two `unanswered` scenes the first frame is the last one the target answered with, and the last is on another link: the agent passing on the logout of the one that ended. tMs counts from the first frame of the scene",
	},
	jsonl<object>("w3-failures/step-w3-stream-ends.jsonl"),
);

// ── which frame a list answers ───────────────────────────────────────────
interface ListRound {
	arrangement: string;
	target: {
		secrets: string;
		ports: Array<{ interface: string; secrets: string }>;
	};
	answers: Record<string, Record<string, string>>;
}
const listOf = (names: string) =>
	names === "none" ? [] : names.split(",").map((n) => (n === "empty" ? "" : n));
write(
	"fixtures/romon/7.25.3-secret-lists.jsonl",
	{
		...lab,
		lab: "two x86_64 CHRs on one socket link; S1 and S2 stand for the RoMON secrets",
		report: `${HERE}/r3-open/report.yaml`,
		note: "what one router answered to discovery frames of our own, in the order they were sent. global and port are its lists, an empty string in a list is an empty entry. A port with no list, [], uses the global one. hello is the secret of a hello sent just before; the peer router sent none, but in the last arrangement hellos with S1. fits is the secret whose digest the frame holds, hashed its byte 15. answer is the secret of the reply, `zero` for a plain one, null for none",
	},
	(
		JSON.parse(text("r3-open/control-lists.json")) as { rows: ListRound[] }
	).rows.flatMap(({ arrangement, target, answers }) =>
		Object.entries(answers).flatMap(([pass, frames]) =>
			Object.entries(frames).map(([frame, answer]) => ({
				arrangement,
				global: listOf(target.secrets),
				port: listOf(
					target.ports.find((x) => x.interface === "ether2")?.secrets ?? "none",
				),
				hello: /hashed with (S\d)$/.exec(pass)?.[1] ?? null,
				frame: {
					fits: /^S\d/.exec(frame)?.[0] ?? null,
					hashed: frame === "plain" || frame.endsWith("flag 0") ? 0 : 1,
				},
				answer: /^type 2 (\w+)$/.exec(answer)?.[1] ?? null,
			})),
		),
	),
);

// ── how a link through an agent fails ────────────────────────────────────
type Timed = Row & { at: number };
const CAUSES: Record<string, string> = {
	control: "none",
	"agent user without romon": "agent-user-without-romon-policy",
	"target user without winbox": "target-user-without-winbox-policy",
	"target user without ssh": "target-user-without-ssh-policy",
	"target winbox service off": "target-winbox-service-disabled",
	"target RoMON off": "target-romon-off",
	"agent RoMON off": "agent-romon-off",
	"secret on the target only": "secret-on-target-only",
	"secret on the agent only": "secret-on-agent-only",
	"target link down": "target-link-down",
	"link down": "target-link-down",
	"link down for 2 s": "target-link-down-for-2-s",
};
function failureRecords(): object[] {
	const out: object[] = [];
	const load = (part: string) => {
		const all = jsonl<Message>(`w3-failures/step-w3-${part}.jsonl`) as Timed[];
		const replyTo = (tx: Timed) => {
			const later = all.filter(
				(m) =>
					m.direction === "rx" && m.session === tx.session && m.seq > tx.seq,
			);
			return (
				later.find((m) => get(m, SYS_REQID) === get(tx, SYS_REQID)) ??
				later.find((m) => isLinkRefusal(m.decode.entries, path(tx, SYS_TO)))
			);
		};
		const logouts = all.filter(
			(m) => m.direction === "rx" && get(m, SYS_CMD) === CMD_DISCONNECTED,
		);
		/** Links by the session that opened them. */
		const opener = new Map<number, string>();
		for (const tx of all) {
			if (tx.direction !== "tx" || get(tx, SYS_CMD) !== CMD_ROMON_CONNECT)
				continue;
			const reply = replyTo(tx);
			const link = reply && (get(reply, "0xfe0001") as number | undefined);
			if (link) opener.set(link, tx.session);
		}
		const linkOf = (m: Timed) => path(m, SYS_FROM)[1] ?? 0;
		return { all, replyTo, logouts, opener, linkOf };
	};
	const message = (m: Timed, since: number) => ({
		session: m.session,
		afterMs: m.at - since,
		...part(m),
	});

	const refuse = load("refuse");
	for (const tx of refuse.all) {
		const cause = CAUSES[tx.note ?? ""];
		if (!cause || get(tx, SYS_CMD) !== CMD_ROMON_CONNECT) continue;
		const reply = refuse.replyTo(tx);
		const unknown = refuse.logouts.filter(
			(m) =>
				reply &&
				m.at >= tx.at &&
				m.at <= reply.at + 100 &&
				// `direct` is logged in to the target, whose link ids are its own.
				m.session !== "direct" &&
				!refuse.opener.has(refuse.linkOf(m)),
		);
		out.push({
			kind: "connect-failure",
			cause,
			session: tx.session,
			afterMs: reply ? reply.at - tx.at : null,
			request: part(tx),
			reply: part(reply),
			logouts: unknown.map((m) => message(m, tx.at)),
		});
	}

	const lost = load("lost");
	for (const tx of lost.all) {
		const step =
			/^(during|after|after the undo), (.*?)(?:, request sent)?$/.exec(
				tx.note ?? "",
			);
		if (!step || tx.direction !== "tx") continue;
		const [, when, name] = step;
		const cause = CAUSES[(name ?? "").replace(/, idle$/, "")];
		if (!cause) throw new Error(`make-fixtures: ${tx.note}`);
		const link = path(tx, SYS_TO)[1] ?? 0;
		const reply = lost.replyTo(tx);
		// The next case starts with a connect of its own; what follows is not ours.
		// By place in the transcript: two rows can share a millisecond.
		const next = lost.all.findIndex(
			(m, i) =>
				i > lost.all.indexOf(tx) &&
				m.direction === "tx" &&
				(m.note ?? "").startsWith("link for "),
		);
		const thisCase = next < 0 ? lost.all : lost.all.slice(0, next);
		const ended = lost.logouts.filter(
			(m) => lost.linkOf(m) === link && thisCase.includes(m),
		);
		if (when === "during")
			out.push({
				kind: "break",
				cause,
				openedBy: lost.opener.get(link),
				answeredAfterMs: reply ? reply.at - tx.at : null,
				request: part(tx),
				reply: part(reply),
				logouts: ended.map((m) => message(m, tx.at)),
			});
		else if (ended.some((m) => m.at < tx.at))
			out.push({
				kind: "dead-link",
				cause,
				afterMs: reply ? reply.at - tx.at : null,
				request: part(tx),
				reply: part(reply),
			});
	}
	// Links that nobody used when they ended: the time since the last answer.
	for (const [link, session] of lost.opener) {
		const ended = lost.logouts.filter((m) => lost.linkOf(m) === link);
		const uses = lost.all.filter(
			(m) => m.direction === "tx" && path(m, SYS_TO)[1] === link,
		);
		const last = uses.at(-1);
		const answer = last && lost.replyTo(last);
		const end = ended[0];
		if (!answer || !end || end.at - answer.at < 20_000) continue;
		out.push({
			kind: "idle-end",
			openedBy: session,
			lastAnswer: part(answer),
			logouts: ended.map((m) => message(m, answer.at)),
		});
	}

	const odd = load("odd");
	for (const tx of odd.all) {
		if (!/^low byte |^still open$/.test(tx.note ?? "")) continue;
		const used = path(tx, SYS_TO)[1] ?? 0;
		const opened = [...odd.opener.keys()].find((l) => l >> 8 === used >> 8);
		out.push({
			kind: "low-byte",
			opened,
			used,
			request: part(tx),
			reply: part(odd.replyTo(tx)),
		});
	}
	return out;
}
write(
	"fixtures/winbox-ipc/7.25.3-romon-failures.jsonl",
	{
		...lab,
		lab: "two x86_64 CHRs on one socket link; one thing was changed for each cause and undone after it",
		report: `${HERE}/w3-failures/report.yaml`,
		note: "decoded M2 entries, credentials redacted. A null reply means none came: for a connect in 12 s, in `break` in 15 s or until the link's logout, in low-byte in 3 s. afterMs counts from the request, in idle-end from the last answer. A logout names the session that got it",
	},
	failureRecords(),
);

// ── how a link ends, and what a router has room for ──────────────────────
interface Control<T> {
	cases: T[];
}
const control = <T>(rel: string) =>
	(JSON.parse(text(rel)) as Control<T>).cases.map((c, i) => ({
		...c,
		source: `${HERE}/${rel} cases[${i}]`,
	}));
const REMOVEOBJ = 0xfe0006;
const W4 = "w4-lifetime";
/** What w4.ts waited for a reply: to a try of `end`, to a read, to `policy`. */
const [TRY_MS, READ_MS, REMOVE_MS] = [1500, 3000, 1000];
/** And after a try of `end` returned, for the logout. */
const LOGOUT_MS = 1000;
type Sourced = Message & { source: string };
function linkEndRecords(): object[] {
	const out: object[] = [];
	/** The reply to `tx` in the time the script waited, and the logouts of `link`. */
	const after = <T extends Sourced>(
		all: T[],
		tx: T,
		link: number,
		waitMs: number,
		/** Given when the reply came or the wait for it ended. */
		isWatched: (m: T, returned: number) => boolean = () => false,
	) => {
		const own = all.filter(
			(m) => m.direction === "rx" && m.seq > tx.seq && m.session === tx.session,
		);
		const later = own.filter((m) => m.tMs < tx.tMs + waitMs);
		// By the id, if the request had one. A link id that has ended is
		// refused without it, so an error from the same path counts too.
		const reply =
			later.find(
				(m) =>
					get(tx, SYS_REQID) !== undefined &&
					get(m, SYS_REQID) === get(tx, SYS_REQID),
			) ??
			later.find(
				(m) =>
					get(m, SYS_REQID) === undefined &&
					get(m, SYS_CMD) === undefined &&
					get(m, SYS_STATUS) === STATUS_ERROR &&
					get(m, SYS_ERRNO) !== undefined &&
					same(path(m, SYS_FROM), path(tx, SYS_TO)),
			);
		// An error that relay.ts did not take for an answer ended no wait.
		const taken =
			reply !== undefined &&
			(get(reply, SYS_REQID) !== undefined ||
				isLinkRefusal(reply.decode.entries, path(tx, SYS_TO)));
		const returned = taken ? reply.tMs : tx.tMs + waitMs;
		return {
			reply: part(reply),
			logouts: own
				.filter(
					(m) =>
						isWatched(m, returned) &&
						get(m, SYS_CMD) === CMD_DISCONNECTED &&
						// The low byte is cleared in some, as in logoutMs.
						[link, (link & ~0xff) >>> 0].includes(path(m, SYS_FROM)[1] ?? 0),
				)
				.map((m) => ({ afterMs: m.tMs - tx.tMs, ...part(m) })),
		};
	};
	const linkOf = (all: Sourced[], tx: Sourced) =>
		get(
			all.find(
				(m) =>
					m.direction === "rx" &&
					m.session === tx.session &&
					get(m, SYS_REQID) === get(tx, SYS_REQID),
			) as Message,
			"0xfe0001",
		) as number;

	// Each request a client tried on a link of its own. The push of the first run
	// had request id 0, so the one without an id is from the run on a third lab.
	type Way = { case: string; row: number; source: string };
	const [PUSH, ID_ZERO] = [
		"logout push to [2, link]",
		"logout with request id 0 to [2, link]",
	];
	const rerun = JSON.parse(text(`${W4}/control-rerun-2.json`)) as {
		end: Control<Way>;
		full: Control<{ case: string }>;
		row: Control<{ case: string; "group row": string }>;
	};
	const runs: Array<[Sourced[], Way[]]> = [
		[
			jsonl<Message>(`${W4}/step-w4-end.jsonl`),
			control<Way>(`${W4}/control-end.json`),
		],
		[
			jsonl<Message>(`${W4}/step-w4-end-rerun.jsonl`),
			rerun.end.cases.filter((c) => c.case === PUSH),
		],
	];
	for (const [run, [end, way]] of runs.flatMap(([e, ways], i) =>
		ways.map((w) => [i, [e, w]] as const),
	)) {
		const connect = end.find(
			(m) => m.direction === "tx" && m.note === way.case,
		);
		const read = end.find((m) => m.note === `after ${way.case}`);
		if (!connect || !read) throw new Error(`make-fixtures: ${way.case}`);
		const link = linkOf(end, connect);
		const tx = end.find(
			(m) => m.note === "way" && m.seq > connect.seq && m.seq < read.seq,
		);
		if (!tx) continue; // nothing sent, or removed on the target
		out.push({
			kind: "client-request",
			way: run === 0 && way.case === PUSH ? ID_ZERO : way.case,
			link,
			row: way.row,
			request: part(tx),
			...after(
				end,
				tx,
				link,
				way.case === PUSH ? 0 : TRY_MS, // it waited for no reply to a push
				(m, returned) => m.tMs < returned + LOGOUT_MS,
			),
			readAfter: after(end, read, link, READ_MS).reply,
		});
	}

	// The same removal by users whose group has one policy more than read and winbox.
	// From the run that notes when it began to remove a refused link itself: later
	// logouts are the work of the script.
	const policy = jsonl<Message & { at: number }>(
		`${W4}/step-w4-policy-rerun.jsonl`,
	);
	const removals = policy.filter(
		(m) => m.direction === "tx" && get(m, SYS_CMD) === REMOVEOBJ,
	);
	const results = (
		JSON.parse(text(`${W4}/control-rerun-4.json`)) as {
			policy: Control<{ "removed by the script at"?: number }>;
		}
	).policy.cases;
	if (results.length !== removals.length)
		throw new Error(`make-fixtures: ${removals.length} removals`);
	for (const [i, tx] of removals.entries()) {
		// The script leaves the link alone until it removes the row itself or, when
		// the link has ended, goes on to the next connect.
		const next = policy.find((m) => m.direction === "tx" && m.seq > tx.seq);
		const script = results[i]?.["removed by the script at"];
		const link = path(tx, SYS_TO)[1] ?? 0;
		const connect = policy.findLast(
			(m) =>
				m.direction === "tx" &&
				m.seq < tx.seq &&
				get(m, SYS_CMD) === CMD_ROMON_CONNECT,
		);
		const done = after(policy, tx, link, REMOVE_MS, (m) =>
			script !== undefined ? m.at < script : m.seq < (next?.seq ?? Infinity),
		);
		out.push({
			kind: "policy",
			policies: connect?.note,
			request: part(tx),
			...done,
		});
	}

	// Rows of [13, 4] for users of groups whose number is known.
	type Field = Record<string, unknown>;
	const seen = new Set<unknown>();
	const lists = rerun.row.cases as unknown as Array<{
		"group row": string;
		"sessions as the link lists them": { "rows of this part"?: Field[] };
	}>;
	const groupRow = (group: string) =>
		rerun.row.cases.find((c) => c.case === group)?.["group row"];
	for (const [i, c] of lists.entries()) {
		const listed = c["sessions as the link lists them"]["rows of this part"];
		for (const fields of listed ?? []) {
			const id = fields["0xfe0001"];
			if (seen.has(id)) continue;
			seen.add(id);
			// Users of this leg are named after their group; lab-target is in full.
			const user = String(fields[USER]);
			const group = user === "lab-target" ? "full" : user.slice(11);
			out.push({
				kind: "session-row",
				group,
				groupRow: groupRow(group),
				fields,
				source: `${HERE}/${W4}/control-rerun-2.json row.cases[${i}]`,
			});
		}
	}

	// What the agent ends by itself.
	for (const [lab, rel] of [
		[1, `${W4}/control-ends.json`],
		[2, `${W4}/control-ends-rerun.json`],
	] as const) {
		const { moments } = JSON.parse(text(rel)) as { moments: object[] };
		for (const [i, m] of moments.entries())
			out.push({
				...m,
				kind: "agent-check",
				lab,
				by: (m as { kind: string }).kind,
				source: `${HERE}/${rel} moments[${i}]`,
			});
	}

	for (const c of control<{ case: string }>(`${W4}/control-full.json`))
		if (!c.case.startsWith("last")) out.push({ kind: "eviction", ...c });
	// The count, from the runs that read the sessions before each login; the last
	// one also looked for links that a login ended. The run on the fourth lab had
	// a link too many, see the report.
	const latest = JSON.parse(text(`${W4}/control-rerun-4.json`)) as {
		count: Control<{ case: string }>;
	};
	for (const [lab, name, part] of [
		[3, "control-rerun-2.json full", rerun.full],
		[5, "control-rerun-4.json count", latest.count],
	] as const)
		for (const [i, c] of part.cases.entries())
			if (c.case.startsWith("direct logins to"))
				out.push({
					kind: "slots",
					lab,
					...c,
					source: `${HERE}/${W4}/${name}.cases[${i}]`,
				});
	// Connects answered before the login had finished; one link got requests.
	for (const c of control<{ link?: string; reply?: Entry[] }>(
		`${W4}/control-late-login.json`,
	))
		if (c.reply)
			out.push({
				kind: "early-reply",
				...c,
				reply: { entries: c.reply },
			});
	for (const c of control<{
		case: string;
		"read back": { service: Field[]; user: Field };
		relayed: { status: string };
		read: { status: string };
		"direct login": string;
	}>(`${W4}/control-address.json`))
		out.push({
			kind: "address-list",
			case: c.case,
			service: c["read back"].service[0]?.["available-from"],
			user: c["read back"].user["address"],
			relayed: c.relayed.status,
			read: c.read.status,
			direct: c["direct login"] === "open" ? "open" : "refused",
			source: c.source,
		});
	return out;
}
write(
	"fixtures/winbox-ipc/7.25.3-romon-link-end.jsonl",
	{
		...lab,
		report: `${HERE}/${W4}/report.yaml`,
		note: "decoded M2 entries. A null reply means none came while the script waited: 1.5 s for a client-request, none for a push, 1 s for a policy. In agent-check each pair is the ms since the last new data of [the target, the agent] on one open link; `ended` and `kept` are the links the agent ended and left at that moment",
	},
	linkEndRecords(),
);

// ── the WinBox terminal ──────────────────────────────────────────────────
const T1 = "t1-terminal";
const [TERMINAL_LOGIN, TERMINAL_CLOSE, TERMINAL_DATA, TERMINAL_RESIZE] = [
	0x0a0065, 0x0a0066, 0x0a0067, 0x0a0068,
];
const [BYTES, COUNT, STD_ID] = ["0x000002", "0x000003", "0xfe0001"];

function terminalRecords(): object[] {
	const out: object[] = [];
	const step = (part: string) => jsonl<Message>(`${T1}/step-t1-${part}.jsonl`);
	type Sent = ReturnType<typeof step>[number];
	const command = (m: Message) => get(m, SYS_CMD);
	const slim = (m: Sent | undefined) =>
		m ? { entries: m.decode.entries, source: m.source } : null;
	const replyTo = (rows: Sent[], tx: Sent) =>
		get(tx, SYS_REQID) === undefined
			? undefined
			: rows.find(
					(m) =>
						m.seq > tx.seq &&
						m.session === tx.session &&
						m.direction === "rx" &&
						get(m, SYS_REQID) === get(tx, SYS_REQID),
				);
	const exchange = (kind: string, name: string, rows: Sent[], tx: Sent) =>
		out.push({
			kind,
			case: name,
			request: slim(tx),
			reply: slim(replyTo(rows, tx)),
		});
	const sent = (rows: Sent[], cmd: number) =>
		rows.filter((m) => m.direction === "tx" && command(m) === cmd);

	// Logins: what was sent, the reply, and what the terminal then showed.
	const logins = step("login");
	for (const c of control<{
		case: string;
		state: string;
		colored?: boolean;
		"cursor questions"?: number;
	}>(`${T1}/control-login.json`)) {
		const tx = sent(logins, TERMINAL_LOGIN).find((m) => m.session === c.case);
		if (!tx) throw new Error(`no login for ${c.case}`);
		out.push({
			kind: "login",
			case: c.case,
			request: slim(tx),
			reply: slim(replyTo(logins, tx)),
			state: c.state,
			colored: c.colored,
			questions: c["cursor questions"],
		});
	}

	const policies = step("policy");
	for (const tx of sent(policies, TERMINAL_LOGIN))
		exchange("policy", tx.session, policies, tx);

	const resizes = step("resize");
	const sizes = control<{ columns: number; "lines on a page": number }>(
		`${T1}/control-resize.json`,
	);
	sent(resizes, TERMINAL_RESIZE).forEach((tx, i) => {
		const shown = sizes[i + 1];
		out.push({
			kind: "resize",
			request: slim(tx),
			reply: slim(replyTo(resizes, tx)),
			shown: { columns: shown?.columns, lines: shown?.["lines on a page"] },
		});
	});

	const foreign = step("sessions");
	for (const tx of foreign.filter(
		(m) =>
			m.direction === "tx" && / another connection|nobody/.test(m.note ?? ""),
	)) {
		// The reply that gave the id, to the session that opened the terminal.
		const opening = sent(foreign, TERMINAL_LOGIN)
			.map((m) => replyTo(foreign, m))
			.find((m) => m && get(m, STD_ID) === get(tx, STD_ID));
		out.push({
			kind: "not-mine",
			case: tx.note,
			session: tx.session,
			openedBy: opening?.session ?? null,
			opened: slim(opening),
			request: slim(tx),
			reply: slim(replyTo(foreign, tx)),
		});
	}

	const closes = step("close");
	for (const c of control<{
		case: string;
		state: string;
		"rows left": string[];
	}>(`${T1}/control-close.json`)) {
		const rows = closes.filter((m) => m.session === c.case);
		const tx = sent(rows, TERMINAL_CLOSE)[0];
		out.push({
			kind: "close",
			case: c.case,
			request: slim(tx),
			reply: tx ? slim(replyTo(rows, tx)) : null,
			pushed: slim(
				rows.find((m) => m.direction === "rx" && command(m) === TERMINAL_CLOSE),
			),
			rowsLeft: c["rows left"],
		});
	}

	// One terminal with a long output: every message with bytes or a count, as
	// [direction, bytes, count]. The first of each kind is also given whole.
	const all = step("flow");
	const flow = all.filter((m) => command(m) === TERMINAL_DATA);
	const opening = all.find((m) => command(m) === TERMINAL_LOGIN) as Sent;
	const size = (m: Message) => {
		const v = get(m, BYTES);
		if (typeof v !== "string") return 0;
		const cut = /\.\.\. (\d+) bytes$/.exec(v);
		return cut ? Number(cut[1]) : (v.length - "hex:".length) / 2;
	};
	out.push({
		kind: "window",
		opened: slim(replyTo(all, opening)),
		output: slim(flow.find((m) => m.direction === "rx")),
		input: slim(flow.find((m) => m.direction === "tx" && size(m) > 0)),
		acknowledgement: slim(
			flow.find((m) => m.direction === "tx" && size(m) === 0),
		),
		id: get(flow[0] as Message, STD_ID),
		messages: flow.map((m) => [m.direction, size(m), get(m, COUNT) ?? null]),
		source: `${flow[0]?.source} and the lines after it`,
	});

	for (const c of control<{ case: string; state?: string; output?: string }>(
		`${T1}/control-kinds.json`,
	))
		out.push({ kind: "connection-type", ...c });
	for (const c of control<object>(`${T1}/control-limit.json`))
		out.push({ kind: "limit", ...c });
	return out;
}
write(
	"fixtures/winbox-ipc/7.25.3-terminal.jsonl",
	{
		...lab,
		report: `${HERE}/${T1}/report.yaml`,
		note: "decoded M2 entries of the WinBox terminal on a direct session. Passwords are `<redacted>`. Output over 128 bytes outside `window` is cut to its first 32 and its length",
	},
	terminalRecords(),
);

// ── the terminal through a link ──────────────────────────────────────────
const W5 = "w5-terminal-relay";
function relayedTerminalRecords(): object[] {
	const out: object[] = [];
	type Sent = Message & { source: string };
	const step = (part: string) => jsonl<Message>(`${W5}/step-w5-${part}.jsonl`);
	const cases = <T>(part: string) =>
		(JSON.parse(text(`${W5}/control-${part}.json`)) as { cases: T[] }).cases;
	const slim = (m: Sent | undefined) =>
		m ? { entries: m.decode.entries, source: m.source } : null;
	const command = (m: Message) => get(m, SYS_CMD);
	const relayed = (m: Message) => m.path.length > 1;
	/**
	 * The answer to a request, or the refusal of its link, which has no id. By
	 * place in the file: sessions one after another share names and ids.
	 */
	const replyTo = (rows: Sent[], tx: Sent) => {
		if (get(tx, SYS_REQID) === undefined) return undefined;
		return rows.find(
			(m, i) =>
				i > rows.indexOf(tx) &&
				m.session === tx.session &&
				m.direction === "rx" &&
				(get(m, SYS_REQID) === get(tx, SYS_REQID) ||
					isLinkRefusal(m.decode.entries, tx.path)),
		);
	};

	// One script on a direct terminal and on one through a link: each request.
	const both = step("same").filter((m) => m.path.at(-1) === 76);
	const requests = (viaLink: boolean) =>
		both.filter(
			(m) =>
				m.direction === "tx" &&
				relayed(m) === viaLink &&
				get(m, SYS_REQID) !== undefined,
		);
	// The first direct terminal was opened to wait for the new user.
	const [direct, linked] = [requests(false).slice(1), requests(true)];
	if (direct.length !== linked.length)
		throw new Error(`${direct.length} direct, ${linked.length} relayed`);
	direct.forEach((d, i) => {
		const l = linked[i] as Sent;
		if (d.note !== l.note) throw new Error(`${d.note} against ${l.note}`);
		out.push({
			kind: "same",
			case: d.note,
			direct: { request: slim(d), reply: slim(replyTo(both, d)) },
			relayed: { request: slim(l), reply: slim(replyTo(both, l)) },
		});
	});

	const rights = step("rights");
	const logins = rights.filter(
		(m) => m.direction === "tx" && command(m) === TERMINAL_LOGIN,
	);
	const groups = cases<{ case: string; state?: string }>("rights").filter(
		(c) => !c.case.includes("log of these"),
	);
	if (groups.length !== logins.length)
		throw new Error(`${groups.length} cases, ${logins.length} logins`);
	groups.forEach((c, i) => {
		const tx = logins[i] as Sent;
		if (c.case.startsWith("relayed") !== relayed(tx))
			throw new Error(`${c.case} at ${tx.source}`);
		out.push({
			kind: "policy",
			case: c.case,
			request: slim(tx),
			reply: slim(replyTo(rights, tx)),
			state: c.state ?? null,
		});
	});

	const ids = step("ids");
	for (const tx of ids.filter((m) => / from /.test(m.note ?? "")))
		out.push({
			kind: "not-mine",
			case: tx.note,
			request: slim(tx),
			reply: slim(replyTo(ids, tx)),
		});
	out.push({ kind: "ids", ...cases<object>("ids")[0] });

	const ends = step("ends");
	for (const c of cases<{ case: string; "rows after 4 s": string[] }>("ends")) {
		const rows = ends.filter((m) => m.session === c.case);
		const login = rows.find((m) => command(m) === TERMINAL_LOGIN) as Sent;
		out.push({
			kind: "end",
			case: c.case,
			opened: slim(replyTo(rows, login)),
			// Without a request id: the close of the terminal, logouts of the link.
			pushed: rows
				.filter(
					(m) =>
						m.direction === "rx" &&
						[TERMINAL_CLOSE, CMD_DISCONNECTED].includes(command(m) as number),
				)
				.map(slim),
			rowsLeft: c["rows after 4 s"],
		});
	}

	for (const c of cases<object>("chunks")) out.push({ kind: "chunks", ...c });
	return out;
}
write(
	"fixtures/winbox-ipc/7.25.3-romon-terminal.jsonl",
	{
		...lab,
		report: `${HERE}/${W5}/report.yaml`,
		note: "decoded M2 entries of the WinBox terminal through a RoMON link, and of the same script on a direct session. Passwords are `<redacted>`. chunks: chunk sizes of messages, not their bytes",
	},
	relayedTerminalRecords(),
);
write(
	"fixtures/romon/7.25.3-stream-acks.jsonl",
	{
		...lab,
		report: `${HERE}/${W5}/report.yaml`,
		note: "whole Ethernet frames of links under fast terminal output. Every byte after the second of a data segment is written as 00; acks are as sent. The scenes `reset` end with a target giving up. t is the capture's clock in seconds",
	},
	jsonl<object>(`${W5}/step-w5-streams.jsonl`),
);
write(
	"fixtures/romon/7.25.3-stream-engine.jsonl",
	{
		...lab,
		lab: "one x86_64 CHR, the target, and a RoMON node of our own on its link, without RoMON secrets; the node's ids start with 02:99:99",
		report: `${HERE}/r6-stream/report.yaml`,
		note: "whole Ethernet frames of streams to port 3 of the target, where SSH speaks first. Every byte after the second of a data segment is written as 00; acks are as sent. tMs counts from the first frame of a scene, when the node sent or got it. The last scenes are one segment each, in its pieces",
	},
	["setup", "resend", "arrive", "close", "size"].flatMap((part) =>
		jsonl<object>(`r6-stream/step-r6-${part}.jsonl`),
	),
);
