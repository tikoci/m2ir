/**
 * W1: open RoMON links with command 2001 and find out which fields it needs.
 * No configuration writes. See leg-w1.yaml.
 *
 *   bun w1.ts
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type EncEntry,
	encBool,
	encBytes,
	encStr,
	encU32,
	findEntry,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	CMD_GET,
	CMD_GETALL,
} from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { Router } from "../../harness/lab-setup.ts";
import {
	AgentSession,
	connectFields,
	linkPath,
	parseRomonId,
	type TranscriptRecord,
} from "../../harness/relay.ts";

const MAX_CONNECTS = 50;
const IDENTITY = [24, 1];
const SESSIONS = [13, 4];

const out = (name: string) => join(import.meta.dir, name);
const [recorded, live] = [recordedMachines(), liveMachines()];
const agentMachine = requireOwned(AGENT, recorded, live) as unknown as {
	ports: { winbox: { host: number } };
};
const targetMac = requireOwned(TARGET, recorded, live).networks[1]?.mac ?? "";
const pass = labSecret("lab-target");
const full = connectFields({ romonId: targetMac, user: "lab-target", pass });

interface Case {
	id: string;
	fields: EncEntry[];
}
const KEYS = [4, 6, 7, 8];
const drop = (...keys: number[]) =>
	full.filter((e) => !keys.includes(e.fullKey));
const swap = (entry: EncEntry) =>
	full.map((e) => (e.fullKey === entry.fullKey ? entry : e));
const id = parseRomonId(targetMac);

const CASES: Case[] = [
	{ id: "full", fields: full },
	...KEYS.map((k) => ({ id: `drop-${k}`, fields: drop(k) })),
	{ id: "retype-6-false", fields: swap(encBool(6, false)) },
	{ id: "retype-6-u32-1", fields: swap(encU32(6, 1)) },
	{ id: "retype-4-text", fields: swap(encStr(4, targetMac)) },
	{ id: "retype-7-raw", fields: swap(encBytes(7, Buffer.from("lab-target"))) },
	{ id: "retype-8-raw", fields: swap(encBytes(8, Buffer.from(pass))) },
	{ id: "value-4-short", fields: swap(encBytes(4, id.slice(0, 5))) },
	{ id: "value-7-unknown", fields: swap(encStr(7, "nobody-here")) },
	{ id: "value-8-wrong", fields: swap(encStr(8, "Lab-not-the-password")) },
	...KEYS.flatMap((a, i) =>
		KEYS.slice(i + 1).map((b) => ({
			id: `drop-${a}-${b}`,
			fields: drop(a, b),
		})),
	),
	{ id: "full-again", fields: full },
];

let connects = 0;
type Result = Record<string, unknown>;

async function run(login: string, file: string): Promise<Result[]> {
	const records: TranscriptRecord[] = [];
	const session = await AgentSession.open(
		{
			host: "127.0.0.1",
			port: agentMachine.ports.winbox.host,
			user: login,
			pass: labSecret("lab-agent"),
		},
		{
			label: login,
			secrets: Object.values(readSecrets()),
			onRecord: (r) => records.push(r),
		},
	);
	const results: Result[] = [];
	const open = async (c: Case) => {
		if (++connects > MAX_CONNECTS) throw new Error("w1: connect budget spent");
		const r = await session.connect(c.fields, { note: c.id });
		const result: Result = {
			case: c.id,
			keys: c.fields.map((e) => e.fullKey).sort((a, b) => a - b),
			status: r.status,
			ms: r.ms,
		};
		if (r.status === "refused")
			Object.assign(result, { errno: r.errno, errstr: r.errstr });
		if (r.status === "open") {
			result["link"] = r.link;
			const get = await session.request(linkPath(r.link, IDENTITY), CMD_GET);
			result["identity-read"] = get.status;
			// The sessions list is read once per distinct outcome of interest.
			if (c.id !== "full-again") {
				const all = await session.request(
					linkPath(r.link, SESSIONS),
					CMD_GETALL,
				);
				result["sessions-read"] = all.status;
				if (all.status === "ok")
					result["sessions-rows"] = (
						(findEntry(all.reply, 0xfe0002)?.value as unknown[]) ?? []
					).length;
			}
		}
		results.push(result);
		console.log(login, JSON.stringify(result));
		return r.status === "open";
	};
	try {
		const settings = await session.request([127, 2], CMD_GET, [], {
			note: "RoMON settings on the agent",
		});
		results.push({
			case: "get-127-2",
			status: settings.status,
			...(settings.status === "router-error"
				? { errno: settings.errno, errstr: settings.errstr }
				: {}),
		});
		const accepted: Case[] = [];
		for (const c of CASES) if (await open(c)) accepted.push(c);
		const smallest = accepted.reduce((a, b) =>
			b.fields.length < a.fields.length ? b : a,
		);
		await open({ id: `replay-of-${smallest.id}`, fields: smallest.fields });
	} finally {
		await session.close();
		writeFileSync(
			out(file),
			records.map((r) => `${JSON.stringify(r)}\n`).join(""),
		);
	}
	return results;
}

const routers = [new Router(AGENT), new Router(TARGET)] as const;
const active = async () =>
	Object.fromEntries(
		await Promise.all(
			routers.map(async (r) => [
				r.name,
				((await r.rest("GET", "/user/active")) as Result[]).map(
					({ when: _when, ...row }) => row,
				),
			]),
		),
	) as Result;

const before = await active();
const plusR = await run("lab-agent+r", "step-w1-plus-r.jsonl");
const plain = await run("lab-agent", "step-w1-plain.jsonl");
writeFileSync(
	out("control-active.json"),
	`${JSON.stringify({ before, after: await active() }, null, "\t")}\n`,
);
writeFileSync(
	out("control-results.json"),
	`${JSON.stringify({ connects, "lab-agent+r": plusR, "lab-agent": plain }, null, "\t")}\n`,
);
