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

/** The one plaintext message allowed: GET of the identity, [24,1]. */
const identityRead = (name: string) => [
	["0xff0001", "0x88", [24, 1]],
	["0xff0002", "0x88", [2, 262, 0, 11]],
	[
		"0xff001c",
		"0xa0",
		[`tcp-msg(winbox):${name}@10.0.2.2`, "msg-proxy-7.25.3"],
	],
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
	if (p[0] !== p.length - 2) return refuse("not one whole chunk");
	if (p[1] === TAG_LOGIN) {
		// [length][06][user][00][32-byte public key][parity]
		const zero = 2 + names.targetUser.length;
		if (
			p.length !== zero + 1 + PUBLIC_KEY + 1 ||
			p.toString("latin1", 2, zero) !== names.targetUser ||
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
	const entries = (() => {
		try {
			return decodeM2(p.subarray(M2_START)).entries;
		} catch {
			return refuse("not an M2 message");
		}
	})();
	const seen = entries.map((e) => [
		`0x${e.fullKey.toString(16).padStart(6, "0")}`,
		`0x${e.tcode.toString(16)}`,
		losslessValue(e.value),
	]);
	if (JSON.stringify(seen) !== JSON.stringify(identityRead(names.agentUser)))
		return refuse("not the expected plaintext message");
	const { agentUser } = names;
	let at = p.indexOf(agentUser);
	while (at >= 0) {
		const end = at + agentUser.length;
		p.fill("a", at, end);
		at = p.indexOf(agentUser, end);
	}
	return { replaced: ["agent user"], payloadHex: p.toString("hex") };
}
