// cspell:ignore ASKPASS ROSSSH IdentitiesOnly
/**
 * What the parts of s1.ts drive: consoles on the agent, the lab's SSH keys,
 * the native API, and the overlay's port 3 and port 1 in the capture.
 *
 * A console is typed into only at a prompt that was read first. The prompt
 * names the router, which is how a client can tell the agent from the target.
 */
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { join } from "node:path";
import { toFrameRecord, withoutPayload } from "../../harness/decode-pcap.ts";
import { liveMachines } from "../../harness/lab-machines.ts";
import {
	LAB_DIR,
	labSecret,
	readSecrets,
	saveSecret,
} from "../../harness/lab-secrets.ts";
import { agent, type Json, open } from "../../harness/leg.ts";
import { field, isRomon } from "../../harness/overlay.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import { CursorProbe, plainText, Terminal } from "../../harness/terminal.ts";

// ── keys ────────────────────────────────────────────────────────────────
const KEYS = join(LAB_DIR, "keys");
const pemBody = (file: string) =>
	readFileSync(file, "utf8")
		.split("\n")
		.filter((l) => l && !l.startsWith("-----"))
		.join("");
const field32 = (b: Buffer) => {
	const length = Buffer.alloc(4);
	length.writeUInt32BE(b.length);
	return Buffer.concat([length, b]);
};
/** One key pair for our own ssh client, one for the agent's. Both stay local. */
export function labKeys() {
	mkdirSync(KEYS, { recursive: true, mode: 0o700 });
	const [host, pem] = [join(KEYS, "host"), join(KEYS, "agent.pem")];
	if (!existsSync(host)) {
		const args = ["-q", "-t", "ed25519", "-N", "", "-C", "m2ir-lab"];
		Bun.spawnSync(["ssh-keygen", ...args, "-f", host]);
	}
	if (!existsSync(pem)) {
		const pair = generateKeyPairSync("ed25519");
		// RouterOS takes PEM only, no OpenSSH private keys.
		const text = pair.privateKey.export({ type: "pkcs8", format: "pem" });
		writeFileSync(pem, text, { mode: 0o600 });
		const raw = pair.publicKey.export({ type: "spki", format: "der" });
		const type = "ssh-ed25519";
		const blob = Buffer.concat([
			field32(Buffer.from(type)),
			field32(raw.subarray(-32)),
		]).toString("base64");
		writeFileSync(join(KEYS, "agent.pub"), `${type} ${blob} m2ir-lab-agent`);
	}
	// So that check-redaction.ts looks for them.
	saveSecret("key/agent.pem", pemBody(pem));
	saveSecret("key/host", pemBody(host).slice(-60));
	return {
		hostFile: host,
		hostPublic: readFileSync(`${host}.pub`, "utf8").trim(),
		agentFile: pem,
		agentPublic: readFileSync(join(KEYS, "agent.pub"), "utf8").trim(),
	};
}

// ── text ────────────────────────────────────────────────────────────────
const fingerprints: string[] = [];
/** Without escape sequences, secrets and the values of a lab's host keys. */
export function clean(text: string): string {
	let out = plainText(text).replace(/\r+\n?/g, "\n");
	for (const s of Object.values(readSecrets()))
		out = out.replaceAll(s, "<redacted>");
	return out
		.replace(/SHA256:[A-Za-z0-9+/]{43}=?/g, (f) => {
			const key = f.replace("=", "");
			if (!fingerprints.includes(key)) fingerprints.push(key);
			return `SHA256:<key ${fingerprints.indexOf(key) + 1}>`;
		})
		.replace(/(?:^ +M[M I]{2}.*K *\n)+/gm, "<banner>\n")
		.replace(/\n{2,}/g, "\n")
		.trim();
}

// ── consoles on the agent ───────────────────────────────────────────────
export type At =
	| "agent"
	| "target"
	| "trust"
	| "mismatch"
	| "password"
	| "change-password"
	| "closed"
	| "none";
export interface Console {
	kind: string;
	output: () => string;
	write: (text: string) => Promise<void>;
	/** Take what has come. Returns the bytes. */
	poll: () => Promise<number>;
	closed: () => boolean;
	close: () => Promise<void>;
}
/** What the console waits for, by the end of what it printed since `from`. */
export function where(c: Console, from: number): At {
	if (c.closed()) return "closed";
	const text = plainText(c.output().slice(from)).trimEnd();
	if (/<y\/n>$/.test(text))
		return text.lastIndexOf("host key mismatch") >
			text.lastIndexOf("not trusted")
			? "mismatch"
			: "trust";
	if (/new password>$/.test(text)) return "change-password";
	if (/password:$/i.test(text)) return "password";
	const prompt = text.match(/\[[^\]\s]*@romon-(agent|target)\] >$/);
	if (prompt) return prompt[1] as At;
	return "none";
}

export async function winboxConsole(user: string): Promise<Console> {
	const s = await open("console", agent, `${user}+c`);
	const { terminal: t } = await Terminal.open(s, {
		pass: labSecret(user),
		columns: 150,
		rows: 40,
	});
	if (!t) throw new Error("s1: no terminal");
	let over = false;
	return {
		kind: "winbox",
		output: () => t.output,
		write: (text) => t.type(text),
		poll: async () => {
			const n = await t.poll();
			if (n > 0 && t.state !== "closed") await t.acknowledge();
			return n;
		},
		closed: () => over || s.error !== null || t.state === "closed",
		close: async () => {
			if (over) return;
			over = true;
			if (s.error) return;
			if (t.state !== "closed") await t.close();
			await Bun.sleep(100);
			await s.close();
		},
	};
}

/** Another server than the agent, with another key than our own. */
interface Server {
	port: number;
	file: string;
}
const sshArgs = (user: string, to?: Server) => [
	...["-F", "/dev/null", "-o", "IdentitiesOnly=yes"],
	...["-i", to?.file ?? labKeys().hostFile],
	...["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"],
	...["-o", "LogLevel=ERROR", "-p", String(to?.port ?? ports().ssh.host)],
	`${user}@127.0.0.1`,
];
type Ports = Record<"ssh" | "api", { host: number }>;
const ports = () =>
	(
		liveMachines().find((m) => m.name === agent.name) as unknown as {
			ports: Ports;
		}
	).ports;

/** Copy a file to the agent. `/file/add` would write its contents to the log. */
export function upload(user: string, file: string, as: string): void {
	const args = sshArgs(user).slice(0, -1);
	args[args.indexOf("-p")] = "-P";
	const r = Bun.spawnSync(["scp", "-q", ...args, file, `${user}@127.0.0.1:${as}`]);
	if (!r.success) throw new Error(`s1: scp ${as}: ${r.stderr.toString()}`);
}

export async function sshConsole(user: string): Promise<Console> {
	const p = Bun.spawn(["ssh", "-tt", ...sshArgs(`${user}+c`)], {
		stdin: "pipe",
		stdout: "pipe",
		stderr: "ignore",
	});
	const probe = new CursorProbe(150, 40);
	let [output, seen, over] = ["", 0, false];
	const write = async (text: string) => {
		p.stdin.write(text);
		await p.stdin.flush();
	};
	const reading = (async () => {
		const decoder = new TextDecoder();
		for await (const chunk of p.stdout) {
			const text = decoder.decode(chunk, { stream: true });
			output += text;
			const answer = probe.feed(text);
			// Keystrokes too, so never at a password prompt.
			if (answer && !/password[:>] *$/.test(plainText(output)))
				await write(answer);
		}
		over = true;
	})();
	return {
		kind: "ssh",
		output: () => output,
		write,
		poll: async () => {
			const n = output.length - seen;
			seen = output.length;
			return n;
		},
		closed: () => over,
		close: async () => {
			p.kill();
			await reading.catch(() => {});
		},
	};
}

export interface Step {
	did: string;
	ms: number;
	at: At;
	text: string;
}
/** Types into one console and keeps what came back, step by step. */
export class Dialog {
	readonly steps: Step[] = [];
	private from = 0;
	constructor(readonly c: Console) {}
	get at(): At {
		return where(this.c, this.from);
	}
	/** Read until the console waits for something, or for `until`, or `maxMs`. */
	async settle(did: string, maxMs: number, until?: At): Promise<At> {
		const t0 = performance.now();
		let last = t0;
		while (performance.now() - t0 < maxMs) {
			if ((await this.c.poll()) > 0) last = performance.now();
			else if (
				(until ? this.at === until : this.at !== "none") &&
				performance.now() - last > 120
			)
				break;
			await Bun.sleep(10);
		}
		const at = this.at;
		const ms = Math.round((at === "none" ? performance.now() : last) - t0);
		const text = clean(this.c.output().slice(this.from));
		this.steps.push({ did, ms, at, text });
		return at;
	}
	/** `did` is what the evidence shows in place of a password. */
	async type(input: string, maxMs = 8000, did = clean(input)): Promise<At> {
		// Two lines typed there would set a password.
		if (this.at === "change-password" && input !== "\x03")
			throw new Error("s1: refusing to answer a password change");
		await this.c.poll();
		this.from = this.c.output().length;
		await this.c.write(input);
		return this.settle(did, maxMs);
	}
	/** A line to a console prompt. */
	line = (text: string, maxMs?: number) => this.type(`${text}\r`, maxMs, text);
	/** The password of `user`, only where one is asked for. */
	async password(user: string, maxMs?: number): Promise<At> {
		if (this.at !== "password")
			throw new Error(`s1: no password prompt but ${this.at}`);
		return this.type(`${labSecret(user)}\r`, maxMs, `password of ${user}`);
	}
	/** Back to the agent's prompt from wherever this is. */
	async leave(): Promise<At> {
		for (let i = 0; i < 4 && !["agent", "closed"].includes(this.at); i++)
			if (this.at === "target") await this.line("/quit");
			else await this.type("\x03", 4000, "Ctrl-C");
		return this.at;
	}
}
export async function dialog(
	user: string,
	kind: "winbox" | "ssh" = "winbox",
): Promise<Dialog> {
	const c = await (kind === "ssh" ? sshConsole : winboxConsole)(user);
	const d = new Dialog(c);
	if ((await d.settle("open", 8000)) !== "agent")
		throw new Error(`s1: no prompt on the agent: ${d.steps[0]?.text}`);
	d.steps.length = 0;
	return d;
}

// ── without a console ───────────────────────────────────────────────────
export async function sshExec(
	user: string,
	command: string,
	maxMs = 10_000,
) {
	const t0 = performance.now();
	const p = Bun.spawn(["ssh", "-T", ...sshArgs(user), command], {
		stdin: "ignore",
		stdout: "pipe",
		stderr: "pipe",
	});
	const timer = setTimeout(() => p.kill(), maxMs);
	const [out, err, exit] = await Promise.all([
		new Response(p.stdout).text(),
		new Response(p.stderr).text(),
		p.exited,
	]);
	clearTimeout(timer);
	return {
		ms: Math.round(performance.now() - t0),
		exit,
		stdout: clean(out),
		stderr: clean(err),
	};
}

/** Did `command` print `in`, after a login by password over TCP? */
export async function sshPassword(
	user: string,
	password: string,
	command: string,
	port: number,
): Promise<boolean> {
	const args = sshArgs(user, { port, file: "/dev/null" });
	const by = ["PubkeyAuthentication=no", "NumberOfPasswordPrompts=1"];
	const p = Bun.spawn(
		["ssh", "-T", ...by.flatMap((o) => ["-o", o]), ...args, command],
		{
			env: {
				...process.env,
				SSH_ASKPASS: join(import.meta.dir, "ask.sh"),
				SSH_ASKPASS_REQUIRE: "force",
				LAB_ASK: password,
			},
			stdin: "ignore",
			stdout: "pipe",
			stderr: "ignore",
			timeout: 15_000,
		},
	);
	return (await new Response(p.stdout).text()).trim() === "in";
}

/** One native API command; every sentence of the answer. */
export async function nativeApi(user: string, words: string[], maxMs = 10_000) {
	const socket = connect({ host: "127.0.0.1", port: ports().api.host });
	await new Promise<void>((ok, no) => {
		socket.once("connect", ok);
		socket.once("error", no);
	});
	let [buf, sentence]: [Buffer, string[]] = [Buffer.alloc(0), []];
	let sentences: string[][] = [];
	socket.on("data", (d: Buffer) => {
		buf = Buffer.concat([buf, d]);
		for (;;) {
			const first = buf[0];
			if (first === undefined) return;
			if (first >= 0xc0) throw new Error("s1: API word too long");
			const head = first < 0x80 ? 1 : 2;
			if (buf.length < head) return;
			const n = head === 1 ? first : ((first & 0x3f) << 8) | (buf[1] ?? 0);
			if (buf.length < head + n) return;
			const word = buf.subarray(head, head + n).toString();
			buf = buf.subarray(head + n);
			if (n > 0) sentence.push(word);
			else {
				sentences.push(sentence);
				sentence = [];
			}
		}
	});
	const say = async (all: string[]) => {
		sentences = [];
		const t0 = performance.now();
		for (const w of [...all, ""]) {
			const b = Buffer.from(w);
			if (b.length >= 0x4000) throw new Error("s1: API word too long");
			socket.write(
				b.length < 0x80
					? Buffer.from([b.length])
					: Buffer.from([0x80 | (b.length >> 8), b.length & 0xff]),
			);
			socket.write(b);
		}
		const over = () =>
			sentences.some((s) => s[0] === "!done" || s[0] === "!fatal");
		while (!over() && performance.now() - t0 < maxMs) await Bun.sleep(5);
		return {
			ms: Math.round(performance.now() - t0),
			sentences: sentences.map((s) => s.map(clean)),
		};
	};
	try {
		const login = await say([
			"/login",
			`=name=${user}`,
			`=password=${labSecret(user)}`,
		]);
		if (login.sentences[0]?.[0] !== "!done")
			throw new Error("s1: API login refused");
		return await say(words);
	} finally {
		socket.destroy();
	}
}

// ── the overlay ─────────────────────────────────────────────────────────
export const mark = () => pcapEnd(readFileSync(agent.pcap));
export interface Data {
	/** Seconds since the first frame returned. */
	t: number;
	from: "agent" | "target";
	source: number;
	destination: number;
	type: string;
	sequence: number;
	acknowledgement: number;
	bytes: number;
	payload: string;
}
const SEGMENTS = ["connect", "accept", "data", "ack", "close", "reset"];
export const romonFrames = (since: number) =>
	framesFrom(readFileSync(agent.pcap), since).filter((f) => isRomon(f.bytes));
/**
 * The frames of a stream on `port`, for the repo: payloads are zeros but for
 * the line in which an SSH side names itself.
 */
export function streamFrames(since: number, port: number): string[] {
	const BANNER = "SSH-2.0-ROSSSH\r\n";
	const o = { nic: agent.nic, capturePoint: "romon-agent/ether2" };
	const all = romonFrames(since)
		.filter((f) => f.bytes[14] === 3)
		.map((f, _, all) => toFrameRecord(f, { ...o, t0: all[0]?.t ?? 0 }));
	return all
		.filter((r) =>
			["data.source-port", "data.destination-port"].some(
				(name) => Number(field(r.decode, name)) === port,
			),
		)
		.map((r) => {
			const hex = String(field(r.decode, "data.payload") ?? "");
			const named = hex.startsWith(Buffer.from(BANNER).toString("hex"));
			const { decode: _, frameHex: __, ...head } = r;
			const bytes = withoutPayload(r, named ? BANNER.length : 0);
			return JSON.stringify({ ...head, frameHex: bytes.toString("hex") });
		});
}
/** Data frames for `port` at either end, from the agent's side of the link. */
export function dataSince(since: number, port: number): Data[] {
	let t0: number | null = null;
	return romonFrames(since).flatMap((f) => {
		if (f.bytes[14] !== 3) return [];
		const { decode } = toFrameRecord(f, {
			nic: agent.nic,
			capturePoint: "romon-agent/ether2",
			t0: 0,
		});
		const get = (name: string) => field(decode, name);
		const [source, destination] = [
			Number(get("data.source-port")),
			Number(get("data.destination-port")),
		];
		if (source !== port && destination !== port) return [];
		t0 ??= f.t;
		const payload = String(get("data.payload") ?? "");
		return [
			{
				t: Number((f.t - t0).toFixed(4)),
				from: destination === port ? "agent" : "target",
				source,
				destination,
				type: SEGMENTS[Number(get("stream.type"))] ?? "?",
				sequence: Number(get("stream.sequence")),
				acknowledgement: Number(get("stream.acknowledgement")),
				bytes: payload.length / 2,
				payload,
			},
		];
	});
}
/** `12 agent data` and so on, for a table. */
export function countBy(rows: Data[]): Json {
	const out: Record<string, number> = {};
	for (const r of rows) {
		const key = `${r.from} ${r.type}`;
		out[key] = (out[key] ?? 0) + 1;
	}
	return out;
}
