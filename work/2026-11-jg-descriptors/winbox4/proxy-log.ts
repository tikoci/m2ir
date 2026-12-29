/**
 * What the decrypting proxy may write about a message. A message without a
 * credential keeps its exact plaintext (`hex`). One with a credential, or one
 * that does not decode and so cannot be checked, is `withheld`: decoded and
 * redacted entries when there are any, never bytes.
 */

import { decodeM2, findEntry } from "../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	CMD_ROMON_CONNECT,
	redactM2,
} from "../../2026-11-romon/harness/redact.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export class ProxyLog {
	private readonly secrets: Set<string>;
	constructor(secrets: Iterable<string>) {
		// A blank or short lab password cannot be searched for; the redaction
		// by key still applies.
		this.secrets = new Set([...secrets].filter((s) => s.length >= 8));
	}

	message(plain: Uint8Array): object {
		this.learnTargetPassword(plain);
		const m = redactM2(plain, [...this.secrets]);
		if (!m.ok) return { withheld: true, error: m.error, length: m.length };
		if (m.redacted.length === 0) return { hex: hex(plain) };
		const { to, from, cmd, reqId, entries, redacted } = m;
		return { withheld: true, to, from, cmd, reqId, entries, redacted };
	}

	/** A frame the proxy forwards without decrypting. */
	raw(payload: Uint8Array): object {
		const b = Buffer.from(payload);
		return [...this.secrets].some((s) => b.includes(s))
			? { withheld: true, length: payload.length }
			: { hex: hex(payload) };
	}

	/** The target's password may turn up again outside the connect request. */
	private learnTargetPassword(plain: Uint8Array): void {
		try {
			const m = decodeM2(plain);
			if (findEntry(m, 0xff0007)?.value !== CMD_ROMON_CONNECT) return;
			const v = findEntry(m, 8)?.value;
			if (typeof v === "string" && v.length >= 8) this.secrets.add(v);
		} catch {
			// Undecodable: message() withholds it.
		}
	}
}
