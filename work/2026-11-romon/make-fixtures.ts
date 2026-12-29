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
