// cspell:ignore RMACADDR
/**
 * W2 supplement: what the agent puts in each message it forwards. A link opened
 * with key 4 only is plaintext M2 (W1), so the agent's own capture shows it.
 * One connect, no writes. The first S8 in w2.ts forged the trace as a string;
 * this one also forges it with the type the agent uses.
 *
 *   bun forwarded.ts
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	type EncEntry,
	encBool,
	encBytes,
	encBytes16,
	encStr,
	encStrArray,
	encU32,
	encU32Array,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	buildRequest,
	CMD_GET,
} from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { readCaptureFile } from "../../harness/decode-pcap.ts";
import { AGENT, TARGET } from "../../harness/lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { labSecret, readSecrets } from "../../harness/lab-secrets.ts";
import { field } from "../../harness/overlay.ts";
import { pcapEnd } from "../../harness/pcap.ts";
import { redactM2 } from "../../harness/redact.ts";
import { AgentSession, linkPath, parseRomonId } from "../../harness/relay.ts";

const owned = (name: string) =>
	requireOwned(name, recordedMachines(), liveMachines());
const agent = owned(AGENT);
const pcap = agent.captures?.["ether2"] ?? "";
const nic = agent.networks[1]?.mac ?? "";
const secrets = Object.values(readSecrets());
const [WINBOX_PORT, DATA_SEGMENT, PLAIN] = [4, 2, 1];

const FORGED: Array<[string, EncEntry[]]> = [
	["nothing forged", []],
	["SYS_USER", [encStr(0xff000a, "forged-user")]],
	["SYS_POLICY", [encU32(0xff000b, 0xfffffffe)]],
	["SYS_RADDR6", [encBytes16(0xff0013, new Uint8Array(16).fill(0x20))]],
	["trace, string", [encStr(0xff001c, "forged-trace")]],
	["trace, string array", [encStrArray(0xff001c, ["forged-trace"])]],
	["SYS_RMACADDR, raw", [encBytes(0xff0017, Buffer.from("020202020202", "hex"))]],
	["SYS_ROMON, raw", [encBytes(0xff0018, Buffer.from("020202020202", "hex"))]],
	["u32 0xff0010", [encU32(0xff0010, 9)]],
	["bool key 6, u32 array key 9", [encBool(6, true), encU32Array(9, [1, 2])]],
];

const from = pcapEnd(readFileSync(pcap));
const session = await AgentSession.open(
	{
		host: "127.0.0.1",
		port: (agent as unknown as { ports: { winbox: { host: number } } }).ports
			.winbox.host,
		user: "lab-agent",
		pass: labSecret("lab-agent"),
	},
	{ label: "forwarded", secrets },
);
const opened = await session.connect([
	encBytes(4, parseRomonId(owned(TARGET).networks[1]?.mac ?? "")),
]);
if (opened.status !== "open") throw new Error(`forwarded: ${opened.status}`);
/** The extra entries of each request, read back from its bytes. */
const sent: unknown[] = [];
for (const [i, [, extra]] of FORGED.entries()) {
	const plain = buildRequest(
		linkPath(opened.link, [24, 1]),
		CMD_GET,
		session.sourceId,
		100 + i,
		extra,
	);
	const m = redactM2(plain, secrets);
	if (!m.ok) throw new Error(`forwarded: ${m.error}`);
	const keys = extra.map((e) => e.fullKey);
	sent.push(m.entries.filter((e) => keys.includes(Number(e.key))));
	await session.send(plain);
	await Bun.sleep(50);
}
await Bun.sleep(700);
await session.close();

// Each request was sent alone, so each is one segment: [size][01][u16][M2].
const file = readFileSync(pcap);
const { records } = readCaptureFile(
	Buffer.concat([file.subarray(0, 24), file.subarray(from)]),
	nic,
	`${AGENT}/ether2`,
);
// The agent may send a segment twice; the copy has the same bytes.
const seen = new Set<string>();
const rows: unknown[] = [];
for (const r of records) {
	const f = (name: string) => field(r.decode, name);
	if (r.direction !== "tx" || f("data.destination-port") !== WINBOX_PORT)
		continue;
	const payload = Buffer.from(String(f("data.payload") ?? ""), "hex");
	if (f("stream.type") !== DATA_SEGMENT || payload[1] !== PLAIN) continue;
	const bytes = payload.toString("hex");
	if (seen.has(bytes)) continue;
	seen.add(bytes);
	// A message of 255 bytes or more has a 2-byte head every 255 bytes.
	const parts: Buffer[] = [];
	for (let o = 0; o < payload.length; o += 2 + (payload[o] ?? 0))
		parts.push(payload.subarray(o + 2, o + 2 + (payload[o] ?? 0)));
	const m = redactM2(Buffer.concat(parts).subarray(2), secrets);
	const i = m.ok ? (m.reqId ?? 0) - 100 : -1;
	rows.push({ forged: FORGED[i]?.[0] ?? null, sent: sent[i], forwarded: m });
}
if (rows.length !== FORGED.length)
	throw new Error(`forwarded: ${rows.length} of ${FORGED.length} in the capture`);
writeFileSync(
	join(import.meta.dir, "step-w2-forwarded.jsonl"),
	rows.map((r) => `${JSON.stringify(r)}\n`).join(""),
);
console.log(`${rows.length} messages, link ${opened.link}`);
