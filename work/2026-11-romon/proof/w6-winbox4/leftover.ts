// cspell:ignore pcap
/**
 * What ends a link whose client has gone, tried with our own client.
 *
 *   bun leftover.ts trigger   parts of what WinBox sends, then the end of each link
 *   bun leftover.ts file      the same with the file WinBox opens first
 *   bun leftover.ts single    the other first requests one by one
 *   bun leftover.ts direct    the same on direct sessions, 45 s
 *   bun leftover.ts period    one lone link 62 s after a sweep, twice; run after trigger
 *
 * No writes. Needs the W6 lab and its target users (w6.ts users). The ends are
 * read from the capture on the agent's side.
 */
import { readFileSync } from "node:fs";
import { encStr, encU32, findEntry } from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { CMD_GET } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import {
	agent,
	type Checkpoint,
	checkpoint,
	type Json,
	mustOpen,
	open,
	read,
	runPart,
	sessions,
	target,
	waitFor,
} from "../../harness/leg.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { framesFrom } from "../../harness/pcap.ts";
import { type AgentSession, linkPath } from "../../harness/relay.ts";

const WINBOX_PORT = 4;
const STREAM = 3;
const [CONNECT, DATA, CLOSE] = [0, 2, 4];
const QUERY_OPEN = 0xfe000f;
const [SUBSCRIBE, UNSUBSCRIBE, ADOPT] = [0xfe0012, 0xfe0013, 7];
const NEIGHBORS = [127, 4];
const RESOURCE = [24, 2];

interface Stream {
	opened: number;
	last: { agent: number; target: number };
	close: { t: number; by: "agent" | "target" } | null;
}
/** The WinBox streams opened since the checkpoint, in that order. */
function streamsSince(c: Checkpoint): Stream[] {
	const out: Stream[] = [];
	const byPort = new Map<number, { first: unknown; s: Stream; seen: Set<string> }>();
	for (const f of framesFrom(readFileSync(agent.pcap), c.pcap)) {
		if (!isRomon(f.bytes) || f.bytes[14] !== STREAM) continue;
		const r = toFrameRecord(f, { nic: agent.nic, capturePoint: "", t0: 0 });
		const get = (name: string) => field(r.decode, name);
		const [src, dst] = [get("data.source-port"), get("data.destination-port")].map(Number);
		if (src !== WINBOX_PORT && dst !== WINBOX_PORT) continue;
		const by = dst === WINBOX_PORT ? "agent" : "target";
		const port = Number(by === "agent" ? src : dst);
		const type = Number(get("stream.type"));
		const first = get("stream.sequence");
		let own = byPort.get(port);
		if (by === "agent" && type === CONNECT && own?.first !== first) {
			own = {
				first,
				s: { opened: f.t, last: { agent: f.t, target: f.t }, close: null },
				seen: new Set(),
			};
			byPort.set(port, own);
			out.push(own.s);
		}
		if (!own || own.s.close) continue;
		if (type === DATA && !own.seen.has(`${by} ${first}`)) {
			own.seen.add(`${by} ${first}`);
			own.s.last[by] = f.t;
		}
		if (type === CLOSE) own.s.close = { t: f.t, by };
	}
	return out;
}
const s3 = (x: number) => Math.round(x * 1000) / 1000;
const ending = (s: Stream | undefined): Json =>
	s?.close
		? {
				"closed by": s.close.by,
				"lived s": s3(s.close.t - s.opened),
				"since agent data s": s3(s.close.t - s.last.agent),
				"since target data s": s3(s.close.t - s.last.target),
				"closed at": s3(s.close.t),
			}
		: { "closed by": null };

const ask = (s: AgentSession, link: number, path: number[], cmd: number) =>
	s.request(linkPath(link, path), cmd, [], { note: "like WinBox", timeoutMs: 3000 });

const GETOBJ = 0xfe000d;
const [FILE_OPEN, FILE_READ] = [7, 4];
/** WinBox reads the list of GUI files when a window opens. */
const openFile = (s: AgentSession, link: number) =>
	s.request(linkPath(link, [2, 2]), FILE_OPEN, [encStr(1, "list")], {
		note: "like WinBox",
		timeoutMs: 3000,
	});
interface Variant {
	name: string;
	user: string;
	stays?: boolean;
	sends: (s: AgentSession, link: number) => Promise<unknown>;
}
const nothing = async () => {};
const queryOpen: Variant["sends"] = (s, l) => ask(s, l, NEIGHBORS, QUERY_OPEN);

const TRIGGER: Variant[] = [
	{ name: "identity only", user: "case-a", sends: nothing },
	{ name: "query open", user: "case-b", sends: queryOpen },
	{ name: "query open, session stays", user: "case-c", stays: true, sends: queryOpen },
	{ name: "adopt", user: "case-d", sends: (s, l) => ask(s, l, [13, 4], ADOPT) },
	{
		name: "subscribe and unsubscribe",
		user: "case-e",
		sends: async (s, l) => {
			await ask(s, l, RESOURCE, SUBSCRIBE);
			await ask(s, l, RESOURCE, UNSUBSCRIBE);
		},
	},
	{
		name: "query open, closed before the reply",
		user: "case-f",
		sends: async (s, l) => {
			ask(s, l, NEIGHBORS, QUERY_OPEN).catch(() => {});
			await Bun.sleep(1);
		},
	},
	{ name: "identity only, session stays", user: "case-g", stays: true, sends: nothing },
];
const FILE: Variant[] = [
	{ name: "identity only", user: "case-a", sends: nothing },
	{ name: "file open", user: "case-b", sends: openFile },
	{ name: "file open, session stays", user: "case-c", stays: true, sends: openFile },
	{
		name: "file open and read to its end",
		user: "case-d",
		sends: async (s, l) => {
			const o = await openFile(s, l);
			if (o.status === "timeout") throw new Error("leftover: no file");
			const id = findEntry(o.reply, 0xfe0001)?.value;
			if (typeof id !== "number") throw new Error("leftover: no file id");
			return s.request(
				linkPath(l, [2, 2]),
				FILE_READ,
				[encU32(0xfe0001, id), encU32(2, 32768)],
				{ note: "like WinBox", timeoutMs: 3000 },
			);
		},
	},
	{
		name: "the other first requests",
		user: "case-e",
		sends: async (s, l) => {
			await ask(s, l, [13, 4], ADOPT);
			await ask(s, l, [120], 5);
			await ask(s, l, [48, 5], GETOBJ);
			await ask(s, l, [24, 24], GETOBJ);
		},
	},
];

const FIRST = [
	{ name: "[120] command 5", path: [120], command: 5 },
	{ name: "[48, 5] GETOBJ", path: [48, 5], command: GETOBJ },
	{ name: "[24, 24] GETOBJ", path: [24, 24], command: GETOBJ },
];
const SINGLE: Variant[] = [
	...FIRST.map(({ name, path, command }, i) => ({
		name,
		user: `case-${"abc"[i]}`,
		sends: (s: AgentSession, l: number) => ask(s, l, path, command),
	})),
	{
		name: "all three, session stays",
		user: "case-d",
		stays: true,
		sends: async (s, l) => {
			for (const { path, command } of FIRST) await ask(s, l, path, command);
		},
	},
	{
		name: "all three, then a request every 20 s for 100 s",
		user: "case-e",
		stays: true,
		sends: async (s, l) => {
			for (const { path, command } of FIRST) await ask(s, l, path, command);
			void (async () => {
				for (let i = 0; i < 5; i++) {
					await Bun.sleep(20_000);
					await read(s, l, "every 20 s").catch(() => {});
				}
			})();
		},
	},
];

const variants = (list: Variant[]) => async (report: (row: Json) => void) => {
	const c = checkpoint();
	for (const v of list) {
		const s = await open(v.name, agent, "lab-agent+r");
		const link = await mustOpen(s, v.name, v.user);
		await read(s, link, v.name);
		await v.sends(s, link);
		if (v.stays) continue;
		sessions.splice(sessions.indexOf(s), 1);
		await s.close();
	}
	await waitFor(() => {
		const all = streamsSince(c);
		return all.length >= list.length && all.every((x) => x.close);
	}, 400_000, 2000);
	const all = streamsSince(c);
	if (all.length !== list.length)
		throw new Error(`leftover: ${all.length} streams for ${list.length} links`);
	list.forEach((v, i) => {
		report({ case: v.name, "session stays": v.stays === true, ...ending(all[i]) });
	});
};

async function period(report: (row: Json) => void): Promise<void> {
	let sweep: number | null = null;
	let sweepSeen = 0;
	for (const name of ["first, at any time", "62 s after a sweep", "62 s after a sweep, again"]) {
		// By the Mac's clock: the capture's stands still while the Mac sleeps.
		if (sweep !== null)
			await Bun.sleep(Math.max(0, sweepSeen + 62_000 - Date.now()));
		const c = checkpoint();
		const s = await open(name, agent, "lab-agent+r");
		const link = await mustOpen(s, name, "lab-target");
		await read(s, link, name);
		await waitFor(() => streamsSince(c)[0]?.close, 400_000, 1000);
		sweepSeen = Date.now();
		const all = streamsSince(c);
		const end = all[0]?.close;
		if (!end) throw new Error("leftover: the link did not end");
		report({
			case: name,
			"streams seen": all.length,
			...ending(all[0]),
			"after the sweep before s": sweep === null ? null : s3(end.t - sweep),
		});
		if (end.by !== "agent") throw new Error("leftover: not ended by a sweep");
		sweep = end.t;
	}
}

/** The same on direct sessions to the target, which end by themselves. */
async function direct(report: (row: Json) => void): Promise<void> {
	const cases = [
		{ name: "identity only", path: [24, 1], command: CMD_GET },
		{ name: "[120] command 5", path: [120], command: 5 },
		{ name: "[120] GETOBJ", path: [120], command: GETOBJ },
	];
	await Promise.all(
		cases.map(async ({ name, path, command }) => {
			const s = await open(name, target, "lab-target");
			const o = await s.request(path, command, [], { note: name });
			const t0 = Date.now();
			const ended = await waitFor(() => s.error, 45_000, 20);
			report({
				case: name,
				reply: o.status,
				"closed by the router after s": ended ? s3((Date.now() - t0) / 1000) : null,
				"watched s": s3((Date.now() - t0) / 1000),
				error: s.error?.message ?? null,
			});
		}),
	);
}

const PARTS = { direct, trigger: variants(TRIGGER), file: variants(FILE), single: variants(SINGLE), period };
const name = process.argv[2] as keyof typeof PARTS;
if (!PARTS[name]) throw new Error("usage: leftover.ts trigger|file|single|direct|period");
await runPart({
	dir: import.meta.dir,
	leg: "w6",
	name,
	commands: [],
	snapshot: async () => ({
		romon: await agent.rest.rest("GET", "/tool/romon"),
		users: (await target.rows("/user")).map((u) => `${u["name"]} ${u["group"]}`),
	}),
	body: PARTS[name],
});
