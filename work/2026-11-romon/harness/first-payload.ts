/**
 * The first payload of a WinBox stream over RoMON, masked so that it can be
 * committed. An allowlist, not a filter: only the two messages the pilot
 * captured pass, and anything else throws without quoting bytes. A secret
 * nobody listed therefore cannot get through.
 */
import { decodeM2 } from "../../2026-10-chr-extraction/ws3c/m2.ts";
import { losslessValue } from "../../2026-11-winbox-attributes/harness/capture.ts";

const [TAG_PLAIN, TAG_LOGIN] = [1, 6];
const PUBLIC_KEY = 32;
const M2_START = 4;
const TRACE = "tcp-msg(winbox):";

/** The one plaintext message allowed: GET of the identity, [24,1]. */
const identityRead = (name: string) => [
	["0xff0001", "0x88", [24, 1]],
	["0xff0002", "0x88", [2, 262, 0, 11]],
	["0xff001c", "0xa0", [`${TRACE}${name}@10.0.2.2`, "msg-proxy-7.25.3"]],
	["0xff0005", "0x1", true],
	["0xff001b", "0x9", 1],
	["0xff000b", "0x8", 65536],
	["0xff0010", "0x9", 3],
	["0xff0006", "0x9", 32],
	["0xff0007", "0x8", 0xfe000d],
	["0xff0013", "0x18", "hex:00000000000000000000ffff0a000202"],
	["0xff000a", "0x21", name],
];

export interface MaskedPayload {
	replaced: string[];
	payloadHex: string;
}

export function maskFirstPayload(
	payload: Uint8Array,
	names: { agentUser: string; targetUser: string },
): MaskedPayload {
	const refuse = (why: string): never => {
		throw new Error(`maskFirstPayload: ${why}`);
	};
	if (!names.agentUser || !names.targetUser) return refuse("needs both names");
	const p = Buffer.from(payload);
	if (p.length < M2_START || p[0] !== p.length - 2)
		return refuse("not one whole chunk");
	if (p[1] === TAG_LOGIN) {
		// [length][06][user][00][32-byte public key][parity]
		const user = Buffer.from(names.targetUser);
		const zero = 2 + user.length;
		if (
			p.length !== zero + 1 + PUBLIC_KEY + 1 ||
			!p.subarray(2, zero).equals(user) ||
			p[zero] !== 0 ||
			(p[p.length - 1] ?? 0) > 1
		)
			return refuse("not the expected login message");
		p.fill("u", 2, zero).fill(0, zero + 1, zero + 1 + PUBLIC_KEY);
		return { replaced: ["user", "public key"], payloadHex: p.toString("hex") };
	}
	if (p[1] !== TAG_PLAIN) return refuse("unknown framing");
	if (p.readUInt16BE(2) !== p.length - M2_START)
		return refuse("inner length does not fit");
	/** Is it the identity read, sent by `name`? */
	const isReadBy = (name: string) => {
		try {
			const seen = decodeM2(p.subarray(M2_START)).entries.map((e) => [
				`0x${e.fullKey.toString(16).padStart(6, "0")}`,
				`0x${e.tcode.toString(16)}`,
				losslessValue(e.value),
			]);
			return JSON.stringify(seen) === JSON.stringify(identityRead(name));
		} catch {
			return false; // the decoder quotes bytes, so its error is dropped
		}
	};
	if (!isReadBy(names.agentUser))
		return refuse("not the expected plaintext message");
	// The name is in two places: inside the trace, and as the last field.
	const size = Buffer.byteLength(names.agentUser);
	const trace = p.indexOf(`${TRACE}${names.agentUser}@`) + TRACE.length;
	for (const at of [trace, p.length - size]) p.fill("a", at, at + size);
	if (!isReadBy("a".repeat(size))) return refuse("masking went wrong");
	return { replaced: ["agent user"], payloadHex: p.toString("hex") };
}
