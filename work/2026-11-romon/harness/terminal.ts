/**
 * Native client for the WinBox terminal (mepty, #25), on a direct session or
 * through a relay link. The fields are those T1 grounded
 * (proof/t1-terminal/report.yaml).
 *
 * It never answers the change-password prompt: two matching lines typed there
 * set a password. `state` reports the prompt and the caller decides.
 */
import {
	type EncEntry,
	encBool,
	encBytes,
	encodeM2,
	encStr,
	encU32,
	encU32Array,
	findEntry,
} from "../../2026-10-chr-extraction/ws3c/m2.ts";
import { replayBytes } from "../../2026-11-winbox-attributes/harness/capture.ts";
import type { PumpOutcome } from "../../2026-11-winbox-attributes/harness/pump.ts";
import { CMD_TERMINAL_LOGIN } from "./redact.ts";
import type { AgentSession } from "./relay.ts";

export const TERMINAL = 76;
export const CMD_TERMINAL_CLOSE = 0x0a0066;
export const CMD_TERMINAL_DATA = 0x0a0067;
export const CMD_TERMINAL_RESIZE = 0x0a0068;
const SESSION_ID = 0xfe0001;

export function terminalLoginFields(o: {
	pass: string;
	type: string;
	columns: number;
	rows: number;
}): EncEntry[] {
	return [
		encStr(1, o.pass),
		encU32(5, o.columns),
		encU32(6, o.rows),
		encStr(7, o.type),
	];
}

/**
 * Just enough of a VT100 to answer the router's size probe, which comes only
 * when the login names no size: it moves the cursor to an edge and asks where
 * it is. A fixed answer makes it probe for ever.
 */
export class CursorProbe {
	private row = 1;
	private column = 1;
	private pending = "";
	constructor(
		private readonly columns: number,
		private readonly rows: number,
	) {}

	/** Feed output; returns the bytes a terminal would send back. */
	feed(text: string): string {
		let s = this.pending + text;
		this.pending = "";
		let answer = "";
		while (s.length > 0) {
			if (!s.startsWith("\x1b")) {
				this.print(s[0] ?? "");
				s = s.slice(1);
				continue;
			}
			// biome-ignore lint/suspicious/noControlCharactersInRegex: ESC starts every sequence
			const seq = /^\x1b(?:\[([?\d;]*)([@-~])|([^[]))/.exec(s);
			if (!seq) {
				// The sequence continues in the next message.
				this.pending = s;
				break;
			}
			s = s.slice(seq[0].length);
			answer += seq[3]
				? this.escape(seq[3])
				: this.control(seq[1] ?? "", seq[2] ?? "");
		}
		return answer;
	}

	private print(c: string): void {
		if (c === "\r") this.column = 1;
		else if (c === "\n") this.row = Math.min(this.rows, this.row + 1);
		else if (c === "\b") this.column = Math.max(1, this.column - 1);
		else if (c >= " ") this.column = Math.min(this.columns, this.column + 1);
	}

	private escape(c: string): string {
		if (c === "D") this.row = Math.min(this.rows, this.row + 1);
		if (c === "M") this.row = Math.max(1, this.row - 1);
		return c === "Z" ? "\x1b[?1;0c" : "";
	}

	private control(params: string, final: string): string {
		const [a, b] = params.split(";").map((x) => Number(x) || 1);
		const n = a ?? 1;
		if (final === "A") this.row = Math.max(1, this.row - n);
		if (final === "B") this.row = Math.min(this.rows, this.row + n);
		if (final === "C") this.column = Math.min(this.columns, this.column + n);
		if (final === "D") this.column = Math.max(1, this.column - n);
		if (final === "H" || final === "f") {
			this.row = Math.min(this.rows, n);
			this.column = Math.min(this.columns, b ?? 1);
		}
		if (final === "n" && params === "6")
			return `\x1b[${this.row};${this.column}R`;
		if (final === "c") return "\x1b[?1;0c";
		return "";
	}
}

export function plainText(s: string): string {
	return (
		s
			// biome-ignore lint/suspicious/noControlCharactersInRegex: strips escape sequences
			.replace(/\x1b(?:\[[?\d;]*[@-~]|[^[])/g, "")
	);
}

export type TerminalState =
	| "prompt"
	| "change-password"
	| "password"
	/** The password in the login message was wrong or missing. */
	| "login"
	| "closed"
	| "busy";

/**
 * What comes right before a prompt that is new. After a message for the console
 * the old one is drawn again, with one carriage return in place of three or
 * more. Without color neither has `ESC [ K` (W5, T1; every prompt seen fits).
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: ESC starts every sequence
export const NEW_PROMPT = /\r{3}\x1b\[9999B(?:\x1b\[K)?\[/;

export class Terminal {
	/** Everything the router printed, escape sequences included. */
	output = "";
	/** Payload bytes received, which is what key 3 acknowledges. */
	received = 0;
	closedByRouter = false;
	private readonly probe: CursorProbe;
	private readonly decoder = new TextDecoder();

	private constructor(
		private readonly session: AgentSession,
		private readonly path: number[],
		readonly id: number,
		columns: number,
		rows: number,
	) {
		this.probe = new CursorProbe(columns, rows);
	}

	/** Open one. `prefix` is [] on a direct session, [2, link] on a relay. */
	static async open(
		session: AgentSession,
		o: {
			prefix?: number[];
			pass: string;
			type?: string;
			columns?: number;
			rows?: number;
			/** Replaces the login fields, for a drop-one replay. */
			fields?: EncEntry[];
		},
	): Promise<{ terminal: Terminal | null; outcome: PumpOutcome }> {
		const { type = "vt102", columns = 80, rows = 25 } = o;
		const path = [...(o.prefix ?? []), TERMINAL];
		const outcome = await session.request(
			path,
			CMD_TERMINAL_LOGIN,
			o.fields ?? terminalLoginFields({ pass: o.pass, type, columns, rows }),
			{ note: "terminal login" },
		);
		if (outcome.status !== "ok") return { terminal: null, outcome };
		const id = findEntry(outcome.reply, SESSION_ID)?.value;
		if (typeof id !== "number") return { terminal: null, outcome };
		return {
			terminal: new Terminal(session, path, id, columns, rows),
			outcome,
		};
	}

	get state(): TerminalState {
		if (this.closedByRouter) return "closed";
		const screen = plainText(this.output).trimEnd();
		// `>` alone is not enough: "new password>" also ends with it.
		if (/(?:new|repeat new) password>$/.test(screen)) return "change-password";
		if (/password:$/i.test(screen)) return "password";
		if (/(?:^|\n)Login:$/.test(screen)) return "login";
		return /\] >$|\] \S*>$/.test(screen) ? "prompt" : "busy";
	}

	private message(cmd: number, extra: EncEntry[]): Uint8Array {
		return encodeM2([
			encBool(0xff0005, false),
			encU32(0xff0007, cmd),
			encU32Array(0xff0001, this.path),
			encU32Array(0xff0002, [0, this.session.sourceId]),
			encU32(SESSION_ID, this.id),
			...extra,
		]);
	}

	/** A data message with no input: acknowledges output, which lets more come. */
	acknowledge(count = this.received): Promise<void> {
		return this.session.send(
			this.message(CMD_TERMINAL_DATA, [encU32(3, count)]),
			`terminal acknowledge ${count}`,
		);
	}

	/** Type raw bytes. Refused at the change-password prompt, except Ctrl-C. */
	async type(input: string, count = this.received): Promise<void> {
		if (this.state === "change-password" && input !== "\x03")
			throw new Error("terminal: refusing to type into a password change");
		await this.session.send(
			this.message(CMD_TERMINAL_DATA, [
				encBytes(2, new TextEncoder().encode(input)),
				encU32(3, count),
			]),
			"terminal input",
		);
	}

	/**
	 * Stop a running command: Ctrl-C, then wait for a prompt that is new. Only a
	 * new one comes right after `ESC [ 9999 B`; the echo of a long command draws
	 * the old one again without it. `interrupted` is printed for some commands
	 * only (W5 stop). "busy" means that no new prompt came in time. What has
	 * arrived is read first, so the prompt of an earlier command does not count;
	 * one still on its way when this is called does.
	 */
	async interrupt(timeoutMs: number): Promise<TerminalState> {
		await this.poll();
		const at = this.output.length;
		await this.type("\x03");
		const isNew = () => NEW_PROMPT.test(this.output.slice(at));
		const state = await this.readUntil(
			(s) => s === "closed" || (s === "prompt" && isNew()),
			timeoutMs,
		);
		return state === "closed" || isNew() ? state : "busy";
	}

	resize(columns: number, rows: number): Promise<void> {
		return this.session.send(
			this.message(CMD_TERMINAL_RESIZE, [encU32(5, columns), encU32(6, rows)]),
			`terminal resize ${columns}x${rows}`,
		);
	}

	close(): Promise<void> {
		return this.session.send(
			this.message(CMD_TERMINAL_CLOSE, []),
			"terminal close",
		);
	}

	/** Take this terminal's pushed messages. Returns the payload byte count. */
	async poll(o: { answerProbes?: boolean } = {}): Promise<number> {
		let bytes = 0;
		let answer = "";
		const mine = this.session.take(
			(r) =>
				(r.cmd === CMD_TERMINAL_DATA || r.cmd === CMD_TERMINAL_CLOSE) &&
				JSON.stringify(r.from) === JSON.stringify(this.path) &&
				findEntry(replayBytes(r), SESSION_ID)?.value === this.id,
		);
		for (const r of mine) {
			if (r.cmd === CMD_TERMINAL_CLOSE) this.closedByRouter = true;
			const v = findEntry(replayBytes(r), 2)?.value;
			if (!(v instanceof Uint8Array)) continue;
			bytes += v.length;
			const text = this.decoder.decode(v, { stream: true });
			this.output += text;
			answer += this.probe.feed(text);
		}
		this.received += bytes;
		// Probe answers are keystrokes, so they too stay out of a password prompt.
		if (
			answer &&
			(o.answerProbes ?? true) &&
			this.state !== "change-password" &&
			this.state !== "closed"
		)
			await this.type(answer);
		return bytes;
	}

	/** Poll, acknowledging as output arrives, until `done` or the deadline. */
	async readUntil(
		done: (s: TerminalState) => boolean,
		timeoutMs: number,
	): Promise<TerminalState> {
		const deadline = performance.now() + timeoutMs;
		while (performance.now() < deadline) {
			if (this.session.error) throw this.session.error;
			if ((await this.poll()) > 0 && this.state !== "closed")
				await this.acknowledge();
			else if (done(this.state)) return this.state;
			await Bun.sleep(20);
		}
		return this.state;
	}
}
