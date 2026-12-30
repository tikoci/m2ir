/**
 * Build the RoMON fixtures from this directory's committed evidence.
 *
 *   bun work/2026-11-romon/make-fixtures.ts
 *
 * Offline, and needs no raw capture. Each file is JSON lines: line 1 is the
 * provenance, each later line one record that names its source line. The tests
 * in test/profiles/romon/ and test/profiles/winbox-ipc/romon-connect.test.ts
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
