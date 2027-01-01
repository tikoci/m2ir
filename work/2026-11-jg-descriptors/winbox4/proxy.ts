// cspell:ignore quickchr lhost lport
/**
 * Plan step 5: a decrypting WinBox proxy for a lab CHR. WinBox logs in to
 * the proxy (server-side EC-SRP5 with the lab password, srp-server.ts);
 * the proxy logs in to the router with the same user and relays every M2
 * message, decrypted, logged and encrypted again for the other side.
 *
 *   bun proxy.ts --quickchr twin3 --listen 127.0.0.1:18291 --out <dir>
 *
 * Then point WinBox at 127.0.0.1:18291. --listen takes several addresses,
 * separated by commas, and the capture says which one a connection came to.
 * --lab-users a,b also lets users of the RoMON lab in, with the passwords of
 * lab-secrets.ts. A login option behind the name (`name+r`, a RoMON agent
 * login) goes to the router as it came. Output: <dir>/capture.jsonl with
 * one line per message ({conn, seq, dir, tMs, wallMs, tag, hex}; c2s is
 * WinBox -> router) and connection events. The login itself is not logged,
 * but later messages can hold credentials (a RoMON connect carries the
 * target's password, a terminal login the user's), so a message with one is
 * written decoded and redacted, without `hex` (proxy-log.ts). Marks come from drive.ts into <dir>/marks.jsonl. Lab use only;
 * never runs in CI.
 *
 * Connection loss (recovery cases): SIGUSR1 closes every relayed
 * connection on both sides, then holds new logins for holdMs from
 * <dir>/drop.json (default 0) so the driver can change the router while
 * WinBox is disconnected, and acknowledges the hold window (wall-clock
 * start and end) in <dir>/hold.json. The proxy writes its pid to <dir>/proxy.pid;
 * `drive.ts drop` does all of this.
 */
import {
	appendFileSync,
	existsSync,
	mkdirSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { createServer, type Socket } from "node:net";
import { join } from "node:path";
import {
	ChunkConn,
	frameMessage,
} from "../../2026-10-chr-extraction/ws3c/chunk.ts";
import {
	clientShared,
	keygen,
	srpId,
} from "../../2026-10-chr-extraction/ws3c/ec-srp5.ts";
import {
	decryptEnvelope,
	deriveClientKeys,
	encryptEnvelope,
	type SessionKeys,
} from "../../2026-10-chr-extraction/ws3c/session-crypto.ts";
import { readSecrets } from "../../2026-11-romon/harness/lab-secrets.ts";
import { resolveLabTarget } from "../../2026-11-winbox-attributes/harness/target.ts";
import { ProxyLog } from "./proxy-log.ts";
import { serverFinish, serverHello } from "./srp-server.ts";

function usage(): never {
	console.error(
		"usage: proxy.ts --quickchr <name> --listen <host:port>[,...] --out <dir> [--lab-users <name>[,...]] [--padded32]",
	);
	process.exit(2);
}
const argv = process.argv.slice(2);
let machine = "";
let listen = "127.0.0.1:18291";
let outDir = "";
let padded32 = false;
let labUsers: string[] = [];
for (let i = 0; i < argv.length; i++) {
	const t = argv[i];
	if (t === "--quickchr") machine = argv[++i] ?? "";
	else if (t === "--listen") listen = argv[++i] ?? "";
	else if (t === "--out") outDir = argv[++i] ?? "";
	else if (t === "--lab-users") labUsers = (argv[++i] ?? "").split(",");
	else if (t === "--padded32") padded32 = true;
	else usage();
}
if (!machine || !outDir) usage();
mkdirSync(outDir, { recursive: true });
const capPath = join(outDir, "capture.jsonl");
if (existsSync(capPath)) throw new Error(`refusing to overwrite ${capPath}`);

const target = resolveLabTarget(machine, {
	allowedVersions: ["7.25", "7.25.3", "7.26beta4", "7.26rc4"],
});
/** Account name -> password, for both logins. */
const accounts = new Map([[target.user, target.pass]]);
const labSecrets = labUsers.length > 0 ? readSecrets() : {};
for (const name of labUsers) {
	const pass = labSecrets[name];
	if (pass === undefined) throw new Error(`no lab password for ${name}`);
	accounts.set(name, pass);
}
const log = new ProxyLog([...accounts.values(), ...Object.values(labSecrets)]);
/** Login options after `+` are not part of the proof (harness/relay.ts). */
const accountOf = (user: string) => user.split("+")[0] ?? user;
const t0 = performance.now();
const stamp = () => ({
	tMs: Math.round((performance.now() - t0) * 10) / 10,
	wallMs: Date.now(),
});
const write = (o: object) =>
	appendFileSync(capPath, `${JSON.stringify({ ...o, ...stamp() })}\n`);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
write({
	event: "proxy-start",
	machine,
	routeros_version: target.version,
	upstream: `${target.host}:${target.port}`,
	listen,
});
console.log(
	`proxy: ${listen} -> ${machine} (${target.version}) ${target.host}:${target.port}; capture ${capPath}`,
);

/** The router's side of a login, up to its phase-1 reply. */
interface UpstreamLogin {
	conn: ChunkConn;
	/**
	 * Phase 2. `good` says whether WinBox proved the password; if not, the
	 * router gets a wrong proof too. Its reply is the keys, or the refusal as it
	 * came, for WinBox to see.
	 */
	finish(
		good: boolean,
	): Promise<{ keys: SessionKeys } | { refusal: Uint8Array }>;
}
/**
 * onOpen sees the socket as soon as it exists, so that a drop during the login
 * can close it; handle() closes it after a failure.
 */
async function upstreamLogin(
	user: string,
	pass: string,
	onOpen: (c: ChunkConn) => void,
): Promise<UpstreamLogin> {
	const conn = await ChunkConn.open(target.host, target.port, 3_600_000);
	onOpen(conn);
	const kp = keygen();
	const name = new TextEncoder().encode(user);
	await conn.write(
		frameMessage(0x06, new Uint8Array([...name, 0, ...kp.publicKey])),
	);
	const r1 = await conn.readMessage();
	if (r1.tag !== 0x06 || r1.payload.length !== 49)
		throw new Error(`upstream phase 1: tag ${r1.tag} len ${r1.payload.length}`);
	const { shared } = clientShared(
		kp.privateKey,
		r1.payload.subarray(0, 33),
		kp.publicKey,
		srpId(accountOf(user), pass, r1.payload.subarray(33, 49)),
		false,
	);
	return {
		conn,
		finish: async (good) => {
			const proof = good
				? shared.clientConfirm
				: new Uint8Array(shared.clientConfirm.length);
			await conn.write(frameMessage(0x06, proof));
			const r2 = await conn.readMessage();
			return Buffer.from(r2.payload).equals(Buffer.from(shared.serverConfirm))
				? { keys: deriveClientKeys(shared.secret) }
				: { refusal: r2.payload };
		},
	};
}

let connCount = 0;
/** Relayed connections still open, for SIGUSR1. */
const active = new Map<
	number,
	{ down: ChunkConn; up: () => ChunkConn | null }
>();
let holdUntil = 0;
async function handle(sock: Socket): Promise<void> {
	const conn = ++connCount;
	const down = ChunkConn.fromSocket(sock);
	sock.setNoDelay(true);
	write({
		event: "accept",
		conn,
		peer: `${sock.remoteAddress}:${sock.remotePort}`,
		port: sock.localPort,
	});
	// Set by upstreamLogin as soon as the router socket exists.
	const ref: { up: ChunkConn | null } = { up: null };
	active.set(conn, { down, up: () => ref.up });
	try {
		const wait = holdUntil - Date.now();
		if (wait > 0) {
			// WinBox's phase 1 waits in the socket buffer until the hold ends.
			write({ event: "hold", conn, waitMs: wait });
			await new Promise((r) => setTimeout(r, wait));
			write({ event: "release", conn });
		}
		// Phase 1 from WinBox: [user]\0[pubkey:33], optionally behind an
		// inner 0x06 byte (ws3c probe --inner-tag); mirror whatever it used.
		const m1 = await down.readMessage();
		let p = m1.payload;
		// A user name never starts with 0x06, so a leading 0x06 is the inner tag.
		const inner = p[0] === 0x06 ? 1 : 0;
		if (inner) p = p.subarray(1);
		const nul = p.indexOf(0);
		if (m1.tag !== 0x06 || nul < 0 || p.length !== nul + 34) {
			write({
				event: "unexpected-phase1",
				conn,
				tag: m1.tag,
				hex: hex(m1.payload),
			});
			throw new Error(`conn ${conn}: unexpected first message tag ${m1.tag}`);
		}
		const user = new TextDecoder().decode(p.subarray(0, nul));
		const clientKey = p.subarray(nul + 1);
		write({ event: "phase1", conn, user, innerTag: inner === 1 });
		const account = accountOf(user);
		const pass = accounts.get(account);
		if (pass === undefined)
			throw new Error(`conn ${conn}: WinBox user ${user} is not a lab user`);

		const u = await upstreamLogin(user, pass, (c) => {
			ref.up = c;
		});
		const hello = serverHello(account, pass, padded32);
		const pre = inner ? [0x06] : [];
		await down.write(
			frameMessage(0x06, new Uint8Array([...pre, ...hello.reply])),
		);
		const m2 = await down.readMessage();
		const fin = serverFinish(hello, clientKey, m2.payload.subarray(inner));
		const answer = await u.finish(fin.ok);
		if ("refusal" in answer) {
			const text = new TextDecoder().decode(answer.refusal);
			write({ event: "refused", conn, ok: fin.ok, text });
			await down.write(
				frameMessage(0x06, new Uint8Array([...pre, ...answer.refusal])),
			);
			// WinBox closes; the router may be first.
			await Promise.race([down.readMessage(), u.conn.readMessage()]);
			return;
		}
		const { keys } = answer;
		write({ event: "phase2", conn, ok: fin.ok });
		await down.write(
			frameMessage(0x06, new Uint8Array([...pre, ...fin.serverConfirm])),
		);
		console.log(`proxy: conn ${conn} logged in as ${user}`);

		let seq = 0;
		const relay = async (
			from: ChunkConn,
			to: ChunkConn,
			dir: "c2s" | "s2c",
			rx: [Uint8Array, Uint8Array],
			tx: [Uint8Array, Uint8Array],
		) => {
			for (;;) {
				const m = await from.readMessage();
				if (m.tag !== 0x06) {
					write({
						conn,
						seq: ++seq,
						dir,
						tag: m.tag,
						raw: true,
						...log.raw(m.payload),
					});
					await to.write(frameMessage(m.tag, m.payload));
					continue;
				}
				const plain = decryptEnvelope(rx[0], rx[1], m.payload);
				write({ conn, seq: ++seq, dir, tag: 6, ...log.message(plain) });
				await to.write(
					frameMessage(0x06, encryptEnvelope(tx[0], tx[1], plain)),
				);
			}
		};
		const upc = u.conn;
		await Promise.race([
			relay(
				down,
				upc,
				"c2s",
				[fin.keys.receiveAes, fin.keys.receiveHmac],
				[keys.sendAes, keys.sendHmac],
			),
			relay(
				upc,
				down,
				"s2c",
				[keys.receiveAes, keys.receiveHmac],
				[fin.keys.sendAes, fin.keys.sendHmac],
			),
		]);
	} catch (e) {
		const msg = (e as Error).message;
		write({ event: "close", conn, reason: msg });
		console.log(`proxy: conn ${conn} closed: ${msg}`);
	} finally {
		active.delete(conn);
		down.close();
		ref.up?.close();
	}
}

function drop(): void {
	let holdMs = 0;
	const dropPath = join(outDir, "drop.json");
	if (existsSync(dropPath))
		holdMs =
			(JSON.parse(readFileSync(dropPath, "utf8")) as { holdMs?: number })
				.holdMs ?? 0;
	const holdStart = Date.now();
	holdUntil = holdStart + holdMs;
	// The acknowledgement drive.ts classifies its edits against.
	writeFileSync(
		join(outDir, "hold.json"),
		JSON.stringify({ holdStart, holdUntil, holdMs }),
	);
	write({ event: "drop", conns: [...active.keys()], holdMs });
	console.log(`proxy: drop ${[...active.keys()].join(",")}, hold ${holdMs} ms`);
	for (const { down, up } of active.values()) {
		down.close();
		up()?.close();
	}
}

const servers = listen.split(",").map((address) => {
	const [host, port] = address.split(":");
	return createServer((s) => void handle(s)).listen(Number(port), host);
});
const stop = () => {
	write({ event: "proxy-stop" });
	for (const s of servers) s.close();
	process.exit(0);
};
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
process.on("SIGUSR1", drop);
writeFileSync(join(outDir, "proxy.pid"), `${process.pid}\n`);
