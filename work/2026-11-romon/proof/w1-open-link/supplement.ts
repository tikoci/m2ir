/**
 * W1 supplement, after the blind review: replay the reduced request {4, 7, 8}
 * and try key 6 = false without a user. No writes, 5 connects.
 *
 *   bun supplement.ts
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { encBool } from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { CMD_GET } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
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
	type TranscriptRecord,
} from "../../harness/relay.ts";

const IDENTITY = [24, 1];
const [recorded, live] = [recordedMachines(), liveMachines()];
const agent = requireOwned(AGENT, recorded, live) as unknown as {
	ports: { winbox: { host: number } };
};
requireOwned(TARGET, recorded, live);
const romon = (await new Router(TARGET).rest("GET", "/tool/romon")) as Record<
	string,
	string
>;
const full = connectFields({
	romonId: String(romon["current-id"]),
	user: "lab-target",
	pass: labSecret("lab-target"),
});
const reduced = full.filter((e) => e.fullKey !== 6);
const noUserKey6False = [
	encBool(6, false),
	...full.filter((e) => e.fullKey === 4 || e.fullKey === 8),
];

const records: TranscriptRecord[] = [];
for (const [user, cases] of [
	["lab-agent+r", { "reduced-1": reduced, "reduced-2": reduced }],
	[
		"lab-agent",
		{
			"reduced-1": reduced,
			"reduced-2": reduced,
			"no-user-6-false": noUserKey6False,
		},
	],
] as const) {
	const session = await AgentSession.open(
		{
			host: "127.0.0.1",
			port: agent.ports.winbox.host,
			user,
			pass: labSecret("lab-agent"),
		},
		{
			label: user,
			secrets: Object.values(readSecrets()),
			onRecord: (r) => records.push(r),
		},
	);
	for (const [note, fields] of Object.entries(cases)) {
		const c = await session.connect([...fields], { note });
		const read =
			c.status === "open"
				? (await session.request(linkPath(c.link, IDENTITY), CMD_GET)).status
				: "-";
		const link = c.status === "open" ? `0x${c.link.toString(16)}` : "-";
		console.log(user, note, c.status, link, `${c.ms} ms`, "read:", read);
	}
	await session.close();
}
writeFileSync(
	join(import.meta.dir, "step-w1-supplement.jsonl"),
	records.map((r) => `${JSON.stringify(r)}\n`).join(""),
);
