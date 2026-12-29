// cspell:ignore neighbours
/**
 * Credential redaction for M2 messages, and the check that nothing slipped
 * through (romon-discovery-plan.md, Lab shape). A record written to disk
 * holds the decoded message with credential values replaced, never the
 * plaintext bytes and never a hash of them.
 *
 * Two independent rules, either is enough to redact a value:
 *  - by position: the keys below, which hold a credential whatever its value;
 *  - by value: any string or byte field containing a known secret.
 */
import {
	decodeM2,
	findEntry,
	type M2Entry,
	type M2Message,
} from "../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	type LosslessEntry,
	losslessValue,
} from "../../2026-11-winbox-attributes/harness/capture.ts";

export const CMD_ROMON_CONNECT = 2001;
export const CMD_TERMINAL_LOGIN = 0x0a0065;
export const REDACTED = "<redacted>";

/** A secret shorter than this matches unrelated bytes, so it is refused. */
const MIN_SECRET_LENGTH = 8;

export interface RedactedMessage {
	ok: true;
	reqId: number | null;
	to: number[] | null;
	from: number[] | null;
	cmd: number | null;
	entries: LosslessEntry[];
	/** Where a value was replaced, e.g. `0x000008` or `0xfe0002[0].0x000003`. */
	redacted: string[];
}
export interface WithheldMessage {
	ok: false;
	/** Why it did not decode; never quotes the bytes. */
	error: string;
	length: number;
}

const isTextOrBytes = (tcode: number) =>
	[0x20, 0x21, 0x30, 0x31].includes(tcode);
const isStringArray = (tcode: number) => tcode === 0xa0;

const endsWith = (path: number[] | null, tail: number[]) =>
	path !== null &&
	path.length >= tail.length &&
	tail.every((x, i) => path[path.length - tail.length + i] === x);

/** Does this key hold a credential in this message, whatever its value? */
function isCredentialField(
	e: M2Entry,
	cmd: number | null,
	path: number[] | null,
): boolean {
	// Any type, not just string: a retyped replay still carries the password.
	if (cmd === CMD_ROMON_CONNECT) return e.fullKey === 7 || e.fullKey === 8;
	if (cmd === CMD_TERMINAL_LOGIN) return e.fullKey === 1;
	// The relay handler itself, so a reply that echoes the login is covered.
	if (path?.length === 1 && path[0] === 2)
		return (e.fullKey === 7 || e.fullKey === 8) && isTextOrBytes(e.tcode);
	// /tool/romon and /tool/romon/port `secrets` (.jg S3 and S4).
	if (endsWith(path, [127, 2]))
		return e.fullKey === 3 && isStringArray(e.tcode);
	if (endsWith(path, [127, 1]))
		return e.fullKey === 4 && isStringArray(e.tcode);
	return false;
}

export function checkSecrets(secrets: readonly string[]): void {
	for (const s of secrets)
		if (s.length < MIN_SECRET_LENGTH)
			throw new Error(
				`redact: a lab secret is ${s.length} characters, want ${MIN_SECRET_LENGTH} or more`,
			);
}

const contains = (v: string | Uint8Array, secrets: readonly string[]) => {
	const b = typeof v === "string" ? Buffer.from(v) : Buffer.from(v);
	return secrets.some((s) => b.includes(s));
};

export function redactM2(
	plain: Uint8Array,
	secrets: readonly string[],
): RedactedMessage | WithheldMessage {
	checkSecrets(secrets);
	let msg: M2Message;
	try {
		msg = decodeM2(plain);
	} catch (e) {
		// m2.ts quotes surrounding bytes after "ctx"; they may be a password.
		const error = (e as Error).message.split(" ctx")[0] ?? "";
		return { ok: false, error, length: plain.length };
	}
	const num = (k: number) => {
		const v = findEntry(msg, k)?.value;
		return typeof v === "number" ? v : null;
	};
	const path = (k: number) => {
		const v = findEntry(msg, k)?.value;
		return Array.isArray(v) && v.every((x) => typeof x === "number")
			? (v as number[])
			: null;
	};
	const [to, from, cmd] = [path(0xff0001), path(0xff0002), num(0xff0007)];
	const redacted: string[] = [];

	const walk = (m: M2Message, at: string): LosslessEntry[] =>
		m.entries.map((e) => {
			const key = `0x${e.fullKey.toString(16).padStart(6, "0")}`;
			const tcode = `0x${e.tcode.toString(16)}`;
			const here = `${at}${key}`;
			const hide = (): LosslessEntry => {
				redacted.push(here);
				return { key, tcode, value: REDACTED };
			};
			if (
				isCredentialField(e, cmd, to) ||
				isCredentialField(e, cmd, from) ||
				(isTextOrBytes(e.tcode) &&
					contains(e.value as string | Uint8Array, secrets)) ||
				((isStringArray(e.tcode) || e.tcode === 0xb0) &&
					(e.value as (string | Uint8Array)[]).some((x) =>
						contains(x, secrets),
					))
			)
				return hide();
			if (e.tcode === 0x28 || e.tcode === 0x29)
				return { key, tcode, value: walk(e.value as M2Message, `${here}.`) };
			if (e.tcode === 0xa8)
				return {
					key,
					tcode,
					value: (e.value as M2Message[]).map((row, i) =>
						walk(row, `${here}[${i}].`),
					),
				};
			return { key, tcode, value: losslessValue(e.value) };
		});
	const entries = walk(msg, "");
	return { ok: true, reqId: num(0xff0006), to, from, cmd, entries, redacted };
}

// ── the check ───────────────────────────────────────────────────────────

export interface Leak {
	/** Name of the credential, never its value. */
	secret: string;
	form: "text" | "json" | "url" | "hex" | "decimal" | "base64" | "utf-16le";
}

/** Base64 of `s` at each alignment, without the characters its neighbours change. */
function base64Cores(s: string): string[] {
	const b = Buffer.from(s);
	return [0, 1, 2].map((shift) => {
		const enc = Buffer.concat([Buffer.alloc(shift), b])
			.toString("base64")
			.replace(/=+$/, "");
		const start = Math.ceil((shift * 8) / 6);
		const end = Math.floor(((shift + b.length) * 8) / 6);
		return enc.slice(start, end);
	});
}

/** Look for each secret in the text of a file, in every form a leg could write. */
export function findLeaks(
	content: Uint8Array,
	secrets: Readonly<Record<string, string>>,
): Leak[] {
	checkSecrets(Object.values(secrets));
	const raw = Buffer.from(content);
	const text = raw.toString("latin1");
	// Dumps break hex and base64 with spaces, colons and newlines.
	const packedHex = text.toLowerCase().replace(/[\s:]/g, "");
	// A byte array printed as JSON or a list.
	const packedList = text.replace(/[^0-9,]/g, "");
	const packedB64 = text
		.replace(/\s|\\n/g, "")
		.replaceAll("-", "+")
		.replaceAll("_", "/");
	const leaks: Leak[] = [];
	for (const [secret, s] of Object.entries(secrets)) {
		const add = (form: Leak["form"], hit: boolean) => {
			if (hit) leaks.push({ secret, form });
		};
		add("text", raw.includes(s));
		const json = JSON.stringify(s).slice(1, -1);
		add("json", json !== s && raw.includes(json));
		const url = encodeURIComponent(s);
		add("url", url !== s && raw.includes(url));
		add("hex", packedHex.includes(Buffer.from(s).toString("hex")));
		add("decimal", packedList.includes([...Buffer.from(s)].join(",")));
		add(
			"base64",
			base64Cores(s).some((c) => packedB64.includes(c)),
		);
		add("utf-16le", raw.includes(Buffer.from(s, "utf16le")));
	}
	return leaks;
}
