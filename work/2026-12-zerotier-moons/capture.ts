// Capture ZeroTier [149,*] requests and replies into a replay fixture.
//
//   bun work/2026-12-zerotier-moons/capture.ts <host> <winbox-port> <out.json>
//
// For a disposable arm64 CHR with user admin and no password, in the state
// README.md "Lab" describes. ZeroTier identities are replaced with
// same-length placeholders before anything is written: GETALL [149,1]
// returns the private half of the instance identity.
import {
	decodeFixtureEntries,
	type FixtureEntry,
	type FixtureRecord,
} from "../../test/profiles/winbox-ipc/m2-replay";
import { frameMessage } from "../2026-10-chr-extraction/ws3c/chunk";
import {
	decodeM2,
	type EncEntry,
	encStr,
	encU32,
	encU32Array,
	findEntry,
} from "../2026-10-chr-extraction/ws3c/m2";
import {
	type Authed,
	buildRequest,
	CMD_GETALL,
	login,
} from "../2026-10-chr-extraction/ws3c/probe";
import {
	decryptEnvelope,
	encryptEnvelope,
} from "../2026-10-chr-extraction/ws3c/session-crypto";

const CMD_SETOBJ = 0xfe0003;
const OBJ = 0xfe0001;
const ZT_INSTANCE = [149, 1];

const [host, portArg, out] = process.argv.slice(2);
if (!host || !portArg || !out)
	throw new Error("usage: capture.ts <host> <winbox-port> <out.json>");

/** <address>:0:<public>[:<secret>] -> same length, key material zeroed. */
function scrub(bytes: Uint8Array): Uint8Array {
	const text = Buffer.from(bytes).toString("latin1");
	const clean = text.replace(
		/([0-9a-f]{10}:0:)([0-9a-f]{128})(:[0-9a-f]{128})?/g,
		(_, head: string, pub: string, secret?: string) =>
			head + "0".repeat(pub.length) + (secret ? `:${"f".repeat(128)}` : ""),
	);
	return new Uint8Array(Buffer.from(clean, "latin1"));
}

const steps: Array<{
	id: string;
	role: string;
	to: number[];
	cmd: number;
	extra?: EncEntry[];
}> = [
	{
		id: "instance-set-backup-priorities",
		role: "SETOBJ zt1 backup-priorities=ether2:1,ether3:2",
		to: ZT_INSTANCE,
		cmd: CMD_SETOBJ,
		extra: [encU32(OBJ, 1), encU32Array(0x0a, [3, 1, 4, 2])],
	},
	...(
		[
			["instance", 1],
			["controller-network", 3],
			["controller-member", 4],
			["peer", 5],
			["peer-hint", 6],
			["handler-2", 2],
		] as const
	).map(([name, handler]) => ({
		id: `${name}-getall`,
		role: `GETALL [149,${handler}]`,
		to: [149, handler],
		cmd: CMD_GETALL,
	})),
	{ id: "unknown-command", role: "command 99", to: ZT_INSTANCE, cmd: 99 },
	{
		id: "moon-json-no-address",
		role: "command 2 (update-moon-json) without an address",
		to: ZT_INSTANCE,
		cmd: 2,
		extra: [encU32(1, 1)],
	},
	{
		id: "moon-export-unknown",
		role: "command 5 (export-moon) with an unknown moon id",
		to: ZT_INSTANCE,
		cmd: 5,
		extra: [encU32(OBJ, 1), encStr(4, "0000000000000001")],
	},
	{
		id: "moon-orbit-bad-seed",
		role: "command 6 (orbit-moon) with a malformed seed",
		to: ZT_INSTANCE,
		cmd: 6,
		extra: [encU32(OBJ, 1), encStr(4, "0000000000000001"), encStr(5, "zz")],
	},
];

/** Send one request; skip notifications until its own SYS_REQID answers. */
async function exchange(
	s: Authed,
	plain: Uint8Array,
	reqId: number,
): Promise<Uint8Array> {
	await s.conn.write(
		frameMessage(0x06, encryptEnvelope(s.keys.sendAes, s.keys.sendHmac, plain)),
	);
	for (let i = 0; i < 20; i++) {
		const { payload } = await s.conn.readMessage();
		const raw = decryptEnvelope(s.keys.receiveAes, s.keys.receiveHmac, payload);
		if (findEntry(decodeM2(raw), 0xff0006)?.value === reqId) return raw;
	}
	throw new Error(`no reply with SYS_REQID ${reqId} in 20 messages`);
}

/** Refuse a [149,1] reply whose identity (key 2) is not a placeholder. */
function assertScrubbed(id: string, entries: FixtureEntry[]): void {
	const rows = entries.find((e) => e.key === "0xfe0002")?.value;
	if (!Array.isArray(rows)) throw new Error(`${id}: no rows`);
	for (const row of rows as FixtureEntry[][]) {
		const identity = row.find((e) => e.key === "0x000002")?.value;
		if (!/^([0-9a-f]{10}:0:0{128}:f{128})?$/.test(String(identity)))
			throw new Error(`${id}: identity not scrubbed; nothing written`);
	}
}

function record(
	id: string,
	role: string,
	to: number[],
	cmd: number | null,
	reqId: number,
	raw: Uint8Array,
): FixtureRecord {
	const hex = Buffer.from(scrub(raw)).toString("hex");
	const rx = cmd === null;
	return {
		id: `${id}-${rx ? "rx" : "tx"}`,
		role: `${role} ${rx ? "reply" : "request"}`,
		source: `lab CHR A reqId=${reqId} ${rx ? "rx" : "tx"}`,
		hex,
		cmd,
		to: rx ? [0, 11] : to,
		from: rx ? to : [0, 11],
		reqId,
		entries: decodeFixtureEntries(hex),
	};
}

const session = await login(host, Number(portArg), "admin", "", {
	innerTag: false,
	padded32: false,
	timeoutMs: 40_000,
	fromGuess: 11,
});
if ("mschap" in session) throw new Error("server chose the MSCHAP branch");

const records: FixtureRecord[] = [];
let reqId = 2;
for (const step of steps) {
	const plain = buildRequest(
		step.to,
		step.cmd,
		session.sourceId,
		reqId,
		step.extra ?? [],
	);
	records.push(record(step.id, step.role, step.to, step.cmd, reqId, plain));
	const reply = await exchange(session, plain, reqId);
	const rx = record(step.id, step.role, step.to, null, reqId, reply);
	if (step.id === "instance-getall") assertScrubbed(rx.id, rx.entries);
	records.push(rx);
	reqId++;
	// A SETOBJ restarts the ZeroTier service; let the peers come back.
	if (step.cmd === CMD_SETOBJ) await Bun.sleep(25_000);
}
session.conn.close();

await Bun.write(
	out,
	`${JSON.stringify(
		{
			provenance: {
				report: "work/2026-12-zerotier-moons/README.md (2026-12-22)",
				routeros_version: "7.25.3",
				route: "[149,1] [149,2] [149,3] [149,4] [149,5] [149,6]",
				note: "arm64 CHR, zerotier package. Plaintext M2 hex plus decoded entries. ZeroTier identities are same-length placeholders: public key zeroed, secret all f. ZeroTier addresses belong to throwaway lab nodes; 198.51.100.0/24, 203.0.113.0/24 and 192.0.2.0/24 are lab networks.",
			},
			records,
		},
		null,
		"\t",
	)}\n`,
);
console.log(`${records.length} records -> ${out}`);
