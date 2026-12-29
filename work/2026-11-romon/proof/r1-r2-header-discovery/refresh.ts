/**
 * R1 S5: is the discovery traffic nobody asked for caused by open streams?
 * Watch the link with no stream, open one link, watch again. No writes.
 *
 *   bun refresh.ts
 */
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { readCaptureFile } from "../../harness/decode-pcap.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { Router } from "../../harness/lab-setup.ts";
import { field } from "../../harness/overlay.ts";
import { AgentSession, connectFields } from "../../harness/relay.ts";

const WINDOW_MS = 50_000;
const [recorded, live] = [recordedMachines(), liveMachines()];
const agent = requireOwned(AGENT, recorded, live) as unknown as {
	ports: { winbox: { host: number } };
	captures: { ether2: string };
	networks: Array<{ mac: string }>;
};
requireOwned(TARGET, recorded, live);
const pcap = agent.captures.ether2;
const nic = agent.networks[1]?.mac ?? "";

async function watch(name: string) {
	const offset = statSync(pcap).size;
	const from = Date.now() / 1000;
	await Bun.sleep(WINDOW_MS);
	const file = readFileSync(pcap);
	const { records } = readCaptureFile(
		Buffer.concat([file.subarray(0, 24), file.subarray(offset)]),
		nic,
		`${AGENT}/ether2`,
	);
	const requests = { tx: [] as number[], rx: [] as number[] };
	const types: Record<string, number> = {};
	for (const r of records) {
		const type = String(field(r.decode, "header.type"));
		types[type] = (types[type] ?? 0) + 1;
		if (type === "1") requests[r.direction].push(Math.round(r.tMs));
	}
	console.log(name, from, JSON.stringify({ types, requests }));
	return { ms: WINDOW_MS, types, requests };
}

const romon = (await new Router(TARGET).rest("GET", "/tool/romon")) as Record<
	string,
	string
>;
const quiet = await watch("no stream");
const session = await AgentSession.open(
	{
		host: "127.0.0.1",
		port: agent.ports.winbox.host,
		user: "lab-agent",
		pass: labSecret("lab-agent"),
	},
	{ label: "refresh", secrets: Object.values(readSecrets()) },
);
const watching = watch("one stream");
const link = await session.connect(
	connectFields({
		romonId: String(romon["current-id"]),
		user: "lab-target",
		pass: labSecret("lab-target"),
	}),
);
const streaming = await watching;
await session.close();
writeFileSync(
	join(import.meta.dir, "control-refresh.json"),
	`${JSON.stringify(
		{
			note: "requests: ms after the first RoMON frame of the window, type 1 only",
			"no stream": quiet,
			"one stream": { link: link.status, ...streaming },
		},
		null,
		"\t",
	)}\n`,
);
