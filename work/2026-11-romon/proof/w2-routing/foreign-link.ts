/**
 * W2 supplement, S7 again: a link id used by a session that did not open it.
 * w2.ts matched replies by request id only and so called these timeouts. Run
 * after R3's reboot, which changed the target's automatic RoMON id, so it also
 * connects to the old id. No writes, 3 agent logins, 3 connects.
 *
 *   bun foreign-link.ts
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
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

const owned = (name: string) =>
	requireOwned(name, recordedMachines(), liveMachines()) as unknown as {
		ports: { winbox: { host: number } };
		networks: Array<{ mac: string }>;
	};
const secrets = Object.values(readSecrets());
const records: TranscriptRecord[] = [];
const open = (label: string, user: string) =>
	AgentSession.open(
		{
			host: "127.0.0.1",
			port: owned(AGENT).ports.winbox.host,
			user,
			pass: labSecret(user),
		},
		{ label, secrets, onRecord: (r) => records.push(r) },
	);
const connect = (s: AgentSession, romonId: string) =>
	s.connect(
		connectFields({
			romonId,
			user: "lab-target",
			pass: labSecret("lab-target"),
		}),
	);
const current = (
	(await new Router(TARGET).rest("GET", "/tool/romon")) as Record<string, string>
)["current-id"] ?? "";
const [ether1, ether2] = owned(TARGET).networks.map((n) => n.mac);
const link = async (s: AgentSession) => {
	const r = await connect(s, current);
	if (r.status !== "open") throw new Error(`foreign-link: ${r.status}`);
	return r.link;
};
const read = async (s: AgentSession, id: number) => {
	const r = await s.request(linkPath(id, [24, 1]), CMD_GET, [], {
		timeoutMs: 3000,
	});
	return r.status === "timeout"
		? { status: r.status }
		: {
				status: r.status,
				errno: r.errno,
				from: r.rx.from,
				"has request id": r.rx.reqId !== null,
				ms: Math.round(r.rx.tMs - r.tx.tMs),
			};
};
const a = await open("a", "lab-agent");
const b = await open("b", "romon-agent-ro");
const c = await open("c", "lab-agent");
const [la, lb] = [await link(a), await link(b)];
const old = await connect(a, ether2 ?? "");
const out = {
	target: { ether1, ether2, "current-id": current.toLowerCase() },
	"connect to the target's ether2 MAC, its id before the reboot": {
		status: old.status,
		ms: old.ms,
		...(old.status === "refused" ? { errno: old.errno, errstr: old.errstr } : {}),
	},
	links: { a: la, b: lb },
	"a, its own link": await read(a, la),
	"c, the same user, the link of a": await read(c, la),
	"b, another user with a link of its own, the link of a": await read(b, la),
	"b, its own link": await read(b, lb),
	"a, a link id nobody has": await read(a, 0x7f0006),
	"a, its own link with 0 in the low byte": await read(a, la & ~0xff),
	"a, its own link, last": await read(a, la),
};
await Promise.all([a, b, c].map((s) => s.close()));
writeFileSync(
	join(import.meta.dir, "control-foreign-link.json"),
	`${JSON.stringify(out, null, "\t")}\n`,
);
writeFileSync(
	join(import.meta.dir, "step-w2-foreign-link.jsonl"),
	records.map((r) => `${JSON.stringify(r)}\n`).join(""),
);
console.log(JSON.stringify(out, null, 1));
