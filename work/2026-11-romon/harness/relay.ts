/**
 * Native client for the WinBox RoMON relay (#24): log in to the agent, open a
 * link with command 2001, and route messages for the target through
 * SYS_TO [2, link, ...]. The message shapes come from tik4net's notes
 * (source-inventory S11) and are what W1 to W4 test, so every connect field is
 * passed in by the caller and can be dropped or retyped.
 */
import type { ChunkConn } from "../../2026-10-chr-extraction/ws3c/chunk.ts";
import { frameMessage } from "../../2026-10-chr-extraction/ws3c/chunk.ts";
import {
	type EncEntry,
	encBool,
	encBytes,
	encStr,
	findEntry,
} from "../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	buildRequest,
	login,
} from "../../2026-10-chr-extraction/ws3c/probe.ts";
import {
	decryptEnvelope,
	encryptEnvelope,
	type SessionKeys,
} from "../../2026-10-chr-extraction/ws3c/session-crypto.ts";
import type { CorrelatedTransport } from "../../2026-11-winbox-attributes/harness/correlate.ts";
import {
	MessagePump,
	type PumpOutcome,
	type PumpRecord,
} from "../../2026-11-winbox-attributes/harness/pump.ts";
import { CMD_ROMON_CONNECT, checkSecrets, redactM2 } from "./redact.ts";
import { isLinkRefusal } from "./refusal.ts";

export const CMD_LOGOUT = 0xfe0014;
/** First element of SYS_FROM in the logout that names a link. */
const LINK_LOGOUT_ORIGIN = 0xff0003;
const ROMON_ID_LENGTH = 6;

/** One line of a step-*.jsonl transcript: decoded and redacted, no bytes. */
export interface TranscriptRecord {
	seq: number;
	session: string;
	direction: "tx" | "rx";
	/** SYS_TO of a request, SYS_FROM of a reply. */
	path: number[] | null;
	ts: "redacted";
	/** Milliseconds since the session opened. */
	tMs: number;
	decode:
		| { ok: true; entries: unknown[] }
		| { ok: false; error: string; length: number };
	redacted: string[];
	note?: string;
}

export function toTranscript(
	rec: PumpRecord,
	secrets: readonly string[],
): TranscriptRecord {
	const m = redactM2(Buffer.from(rec.plaintextHex, "hex"), secrets);
	return {
		seq: rec.seq,
		session: rec.session,
		direction: rec.direction,
		path: m.ok ? (rec.direction === "tx" ? m.to : m.from) : null,
		ts: "redacted",
		tMs: rec.tMs,
		decode: m.ok
			? { ok: true, entries: m.entries }
			: { ok: false, error: m.error, length: m.length },
		redacted: m.ok ? m.redacted : [],
		...(rec.note === undefined ? {} : { note: rec.note }),
	};
}

export function parseRomonId(id: string): Uint8Array {
	if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(id))
		throw new Error(`relay: bad RoMON id ${JSON.stringify(id)}`);
	return Uint8Array.from(id.split(":"), (x) => Number.parseInt(x, 16));
}

/** The connect fields WinBox sends, by tik4net's account, in its order. */
export function connectFields(target: {
	romonId: string;
	user: string;
	pass: string;
}): EncEntry[] {
	const id = parseRomonId(target.romonId);
	if (id.length !== ROMON_ID_LENGTH) throw new Error("relay: bad RoMON id");
	return [
		encBool(6, true),
		encStr(8, target.pass),
		encStr(7, target.user),
		encBytes(4, id),
	];
}

export function linkPath(link: number, path: number[]): number[] {
	return [2, link, ...path];
}

/**
 * Is this the agent's logout for the link? Others belong to other sessions.
 * The low byte of a link id is a framing tag, and a link that timed out before
 * it logged in is named with 0 there (W1: 0x405 opened, 0x400 logged out).
 */
export function isLinkLogout(rec: PumpRecord, link: number): boolean {
	return (
		rec.direction === "rx" &&
		rec.reqId === null &&
		rec.cmd === CMD_LOGOUT &&
		rec.from?.length === 2 &&
		rec.from[0] === LINK_LOGOUT_ORIGIN &&
		(rec.from[1] === link || rec.from[1] === (link & ~0xff) >>> 0)
	);
}

/** See refusal.ts. */
export function isRefusalWithoutId(rec: PumpRecord, path: number[]): boolean {
	return (
		rec.direction === "rx" &&
		rec.decode.ok &&
		isLinkRefusal(rec.decode.entries, path)
	);
}

export type ConnectOutcome =
	| {
			status: "open";
			link: number;
			/** False: no user was given, or the login had not finished by then. */
			loggedIn: boolean;
			ms: number;
			outcome: PumpOutcome;
	  }
	| {
			status: "refused";
			errno: number | null;
			errstr: string | null;
			ms: number;
			outcome: PumpOutcome;
	  }
	| { status: "timeout"; ms: number; outcome: PumpOutcome };

export interface AgentOptions {
	label: string;
	/** Every credential in play, so the transcript can redact by value too. */
	secrets: readonly string[];
	/** Receives each redacted record as it happens. */
	onRecord?: (r: TranscriptRecord) => void;
	requestTimeoutMs?: number;
	/** Give the login up and close its socket after this long, traffic or not. */
	loginTimeoutMs?: number;
}

export interface AgentLogin {
	host: string;
	port: number;
	/** May carry login options (`name+r`); they are not part of the proof. */
	user: string;
	pass: string;
}

function encrypted(conn: ChunkConn, keys: SessionKeys): CorrelatedTransport {
	return {
		send: (plain) =>
			conn.write(
				frameMessage(0x06, encryptEnvelope(keys.sendAes, keys.sendHmac, plain)),
			),
		recv: async () => {
			const r = await conn.readMessage();
			if (r.tag !== 0x06) throw new Error(`relay: reply tag ${r.tag}`);
			return decryptEnvelope(keys.receiveAes, keys.receiveHmac, r.payload);
		},
	};
}

/** A WinBox session to one router: the agent, or a direct one to compare with. */
export class AgentSession {
	private readonly pump: MessagePump;
	private readonly timeoutMs: number;
	private unread: PumpRecord[] = [];
	private lastReqId = 1; // 1 is the login's adoption request

	constructor(
		transport: CorrelatedTransport,
		readonly sourceId: number,
		private readonly closeSocket: () => void,
		o: AgentOptions,
	) {
		checkSecrets(o.secrets);
		this.timeoutMs = o.requestTimeoutMs ?? 8000;
		const { onRecord } = o;
		this.pump = new MessagePump(transport, {
			label: o.label,
			...(onRecord
				? { onCapture: (r) => onRecord(toTranscript(r, o.secrets)) }
				: {}),
		});
	}

	static async open(to: AgentLogin, o: AgentOptions): Promise<AgentSession> {
		const deadline = new AbortController();
		const timer =
			o.loginTimeoutMs === undefined
				? undefined
				: setTimeout(
						() => deadline.abort(new Error("relay: login deadline")),
						o.loginTimeoutMs,
					);
		const s = await login(to.host, to.port, to.user, to.pass, {
			innerTag: false,
			padded32: false,
			// Socket idle limit. Long, so a leg can watch an idle link; each
			// request has its own timeout.
			timeoutMs: 3_600_000,
			signal: deadline.signal,
			fromGuess: 11,
			accountName: to.user.split("+")[0] ?? to.user,
		}).finally(() => clearTimeout(timer));
		if ("mschap" in s) throw new Error("relay: router took the MSCHAP branch");
		return new AgentSession(
			encrypted(s.conn, s.keys),
			s.sourceId,
			() => s.conn.close(),
			o,
		);
	}

	get error(): Error | null {
		return this.pump.error;
	}

	request(
		path: number[],
		cmd: number,
		extra: EncEntry[] = [],
		o: { timeoutMs?: number; note?: string } = {},
	): Promise<PumpOutcome> {
		const reqId = ++this.lastReqId;
		return this.pump.request(
			buildRequest(path, cmd, this.sourceId, reqId, extra),
			reqId,
			o.timeoutMs ?? this.timeoutMs,
			o.note,
			(r) => isRefusalWithoutId(r, path),
		);
	}

	/** Send without expecting a reply. */
	async send(plain: Uint8Array, note?: string): Promise<void> {
		await this.pump.send(plain, note);
	}

	/** Send 2001 with exactly these fields. 12 s covers the agent's own wait. */
	async connect(
		fields: EncEntry[],
		o: { timeoutMs?: number; note?: string } = {},
	): Promise<ConnectOutcome> {
		const t0 = performance.now();
		const outcome = await this.request([2], CMD_ROMON_CONNECT, fields, {
			timeoutMs: o.timeoutMs ?? 12_000,
			...(o.note === undefined ? {} : { note: o.note }),
		});
		const ms = Math.round(performance.now() - t0);
		if (outcome.status === "timeout") return { status: "timeout", ms, outcome };
		const link = findEntry(outcome.reply, 0xfe0001)?.value;
		if (outcome.status === "ok" && typeof link === "number") {
			const loggedIn = findEntry(outcome.reply, 0x000006)?.value === true;
			return { status: "open", link, loggedIn, ms, outcome };
		}
		const { errno, errstr } = outcome;
		return { status: "refused", errno, errstr, ms, outcome };
	}

	/**
	 * Remove and return the pushed messages that match; the rest stay for
	 * another reader (several terminals and links share one connection).
	 */
	take(match: (r: PumpRecord) => boolean): PumpRecord[] {
		this.unread.push(...this.pump.drain());
		const hit = this.unread.filter(match);
		this.unread = this.unread.filter((r) => !match(r));
		return hit;
	}

	close(): Promise<void> {
		return this.pump.stop(this.closeSocket);
	}
}
