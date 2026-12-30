/**
 * W2 supplement: does a trace entry the client sends reach the target's log
 * and history? One add and one remove, direct and through a link: 4w, 1 connect.
 *
 *   bun forged-trace.ts
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type EncEntry,
	encStr,
	encStrArray,
	encU32,
	findEntry,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { evidenceName, removeRows, withCleanup } from "../../harness/cleanup.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { Router } from "../../harness/lab-setup.ts";
import { AgentSession, connectFields, linkPath } from "../../harness/relay.ts";

type Json = Record<string, unknown>;
const LIST = "m2ir-w2";
const ROWS = [20, 35];
const [ADDOBJ, REMOVEOBJ, ROW_ID] = [0xfe0005, 0xfe0006, 0xfe0001];
const ADDRESS = 0x07_64_33_c6; // 198.51.100.7, least significant byte first
const ROW: EncEntry[] = [
	{ fullKey: 3, tcode: 0x08, value: ADDRESS },
	{ fullKey: 4, tcode: 0x08, value: ADDRESS },
	encStr(0xfe0010, LIST),
	encStrArray(0xff001c, ["forged-trace"]),
];
const owned = (name: string) =>
	requireOwned(name, recordedMachines(), liveMachines()) as unknown as {
		ports: { winbox: { host: number } };
		networks: Array<{ mac: string }>;
	};
const target = new Router(TARGET);
const secrets = Object.values(readSecrets());
const sessions: AgentSession[] = [];
const open = async (router: string, user: string) => {
	const s = await AgentSession.open(
		{
			host: "127.0.0.1",
			port: owned(router).ports.winbox.host,
			user,
			pass: labSecret(user),
		},
		{ label: user, secrets },
	);
	sessions.push(s);
	return s;
};

const out: Json = {};
async function run(name: string, s: AgentSession, path: number[]) {
	const r = await s.request(path, ADDOBJ, ROW);
	if (r.status !== "ok") throw new Error(`forged-trace: ${name} ${r.status}`);
	const [entry] = (await target.rest("GET", "/system/history")) as Json[];
	const log = ((await target.rest("GET", "/log")) as Json[]).at(-1);
	const id = Number(findEntry(r.reply, ROW_ID)?.value);
	const gone = await s.request(path, REMOVEOBJ, [encU32(ROW_ID, id)]);
	out[name] = {
		"history-by": entry?.["by"],
		"history-trace": entry?.["trace"],
		"log-message": log?.["message"],
		removed: gone.status,
	};
	if (gone.status !== "ok")
		throw new Error(`forged-trace: ${name}, removal ${gone.status}`);
}
await withCleanup(async () => {
await run("direct", await open(TARGET, "lab-target"), ROWS);
const agent = await open(AGENT, "lab-agent");
const link = await agent.connect(
	connectFields({
		romonId: owned(TARGET).networks[1]?.mac ?? "",
		user: "lab-target",
		pass: labSecret("lab-target"),
	}),
);
if (link.status !== "open") throw new Error(`forged-trace: ${link.status}`);
await run("relayed", agent, linkPath(link.link, ROWS));
}, [
	async () => {
		owned(TARGET);
		await removeRows(target, LIST);
	},
	() => Promise.all(sessions.map((s) => s.close())),
	(failure) => {
		if (failure) out["failure"] = String(failure);
		writeFileSync(
			join(import.meta.dir, evidenceName("control-forged-trace.json", failure)),
			`${JSON.stringify(out, null, "\t")}\n`,
		);
	},
]);
console.log(JSON.stringify(out, null, 1));
