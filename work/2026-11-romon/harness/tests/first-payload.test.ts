import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { maskFirstPayload } from "../first-payload.ts";

const [login, plain] = readFileSync(
	new URL("../../proof/d-pilot/step-d-first-payloads.jsonl", import.meta.url),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.map((l) => Buffer.from(JSON.parse(l).payloadHex, "hex")) as [Buffer, Buffer];

const names = { agentUser: "someone-011", targetUser: "someone-10" };
/** `b` with every placeholder run of the name's length replaced by `name`. */
const sentBy = (b: Buffer, placeholder: string, name: string | Buffer) => {
	const out = Buffer.from(b);
	const run = placeholder.repeat(name.length);
	for (let at = b.indexOf(run); at >= 0; at = b.indexOf(run, at + run.length))
		out.set(Buffer.from(name), at);
	return out;
};
const rawLogin = sentBy(login, "u", names.targetUser).fill(0xab, 13, 45);
const rawPlain = sentBy(plain, "a", names.agentUser);

describe("maskFirstPayload", () => {
	test("masks the names and the key, and nothing else", () => {
		expect(rawLogin.equals(login) || rawPlain.equals(plain)).toBe(false);
		expect(maskFirstPayload(rawLogin, names).payloadHex).toBe(
			login.toString("hex"),
		);
		expect(maskFirstPayload(rawPlain, names).payloadHex).toBe(
			plain.toString("hex"),
		);
		// Masked input comes back as it is.
		const masked = { agentUser: "a".repeat(11), targetUser: "u".repeat(10) };
		for (const p of [login, plain])
			expect(maskFirstPayload(p, masked).payloadHex).toBe(p.toString("hex"));
	});

	test("a change to any byte is refused, or is masked away", () => {
		for (const [raw, clean] of [
			[rawLogin, login],
			[rawPlain, plain],
		] as const)
			raw.forEach((b, i) => {
				const changed = Buffer.from(raw);
				changed[i] = b ^ 0x20;
				let result = "refused";
				try {
					result = maskFirstPayload(changed, names).payloadHex;
				} catch {}
				const inKey = raw === rawLogin && i >= 13 && i < 45;
				expect(result, `byte ${i}`).toBe(
					inKey ? clean.toString("hex") : "refused",
				);
			});
	});

	test("refuses other lengths and names, quoting nothing", () => {
		const bom = Buffer.from("\ufeffCANARY-1"); // 11 bytes; decoders drop three
		const refused: [Buffer, Partial<typeof names>][] = [
			[Buffer.concat([rawPlain, Buffer.from("CANARY")]), {}],
			[rawPlain.subarray(0, -1), {}],
			[Buffer.from([1, 1, 0]), {}],
			[Buffer.alloc(0), {}],
			[rawPlain, { agentUser: "" }],
			[rawPlain, { agentUser: "CANARY-0011" }],
			[sentBy(plain, "a", bom), { agentUser: "CANARY-1" }],
			[rawLogin, { targetUser: "CANARY" }],
			[sentBy(login, "u", "CAN\0NAME10"), { targetUser: "CAN\0NAME10" }],
		];
		for (const [p, other] of refused) {
			let message = "accepted";
			try {
				maskFirstPayload(p, { ...names, ...other });
			} catch (e) {
				message = (e as Error).message;
			}
			expect(message).toBe(
				"maskFirstPayload: not one of the captured messages",
			);
		}
	});
});
