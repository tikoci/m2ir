/**
 * The first payload of a WinBox stream over RoMON, masked so that it can be
 * committed. Only the two messages the pilot captured pass: with the names
 * and the key overwritten, every byte must equal the masked message below.
 * So the result is always one of these two constants, and anything else
 * throws without quoting bytes.
 */
interface KnownMessage {
	replaced: string[];
	/** Where the name of this account is written. */
	name: { of: "agentUser" | "targetUser"; at: number[]; size: number };
	/** Bytes to zero, from and to. */
	key?: [number, number];
	masked: string;
}

const KNOWN: KnownMessage[] = [
	{
		// EC-SRP5 login: [length][06][user][00][32-byte public key][parity]
		replaced: ["user", "public key"],
		name: { of: "targetUser", at: [2], size: 10 },
		key: [13, 45],
		masked: [
			"2c06757575757575757575750000000000000000000000000000000000000000",
			"0000000000000000000000000001",
		].join(""),
	},
	{
		// Plaintext M2: GET of the identity, [24,1]. The name is in the trace
		// (SYS key 0x1c) and in the last field (0x0a).
		replaced: ["agent user"],
		name: { of: "agentUser", at: [66, 164], size: 11 },
		masked: [
			"ad0100ab4d320100ff88020018000000010000000200ff880400020000000601",
			"0000000000000b0000001c00ffa0020024007463702d6d73672877696e626f78",
			"293a61616161616161616161614031302e302e322e3210006d73672d70726f78",
			"792d372e32352e330500ff011b00ff09010b00ff08000001001000ff09030600",
			"ff09200700ff080d00fe001300ff1800000000000000000000ffff0a0002020a",
			"00ff210b6161616161616161616161",
		].join(""),
	},
];

export interface MaskedPayload {
	replaced: string[];
	payloadHex: string;
}

export function maskFirstPayload(
	payload: Uint8Array,
	names: { agentUser: string; targetUser: string },
): MaskedPayload {
	for (const { replaced, name, key, masked } of KNOWN) {
		const p = Buffer.from(payload);
		const user = Buffer.from(names[name.of]);
		const placeholder = name.of === "agentUser" ? "a" : "u";
		if (p.length !== masked.length / 2 || user.length !== name.size) continue;
		// A NUL would end the name early in a login message.
		if (user.includes(0)) continue;
		if (!name.at.every((at) => p.subarray(at, at + name.size).equals(user)))
			continue;
		for (const at of name.at) p.fill(placeholder, at, at + name.size);
		if (key) p.fill(0, ...key);
		if (p.toString("hex") === masked)
			return { replaced: [...replaced], payloadHex: masked };
	}
	throw new Error("maskFirstPayload: not one of the captured messages");
}
