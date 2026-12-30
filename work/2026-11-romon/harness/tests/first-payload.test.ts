import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { maskFirstPayload } from "../first-payload.ts";

// The committed payloads hold placeholders of the same length as the names,
// so they are valid input with the placeholders as the names.
const names = { agentUser: "a".repeat(11), targetUser: "u".repeat(10) };
const [login, plain] = readFileSync(
	new URL("../../proof/d-pilot/step-d-first-payloads.jsonl", import.meta.url),
	"utf8",
)
	.trimEnd()
	.split("\n")
	.map((l) => Buffer.from(JSON.parse(l).payloadHex, "hex")) as [Buffer, Buffer];

/** `b` with `text` written at `at`. */
const patched = (b: Buffer, at: number, text: string) => {
	const out = Buffer.from(b);
	out.write(text, at, "latin1");
	return out;
};
/** A plaintext chunk around an M2 body. */
const chunk = (body: Buffer) =>
	Buffer.concat([
		Buffer.from([body.length + 2, 1, body.length >> 8, body.length & 0xff]),
		body,
	]);

describe("maskFirstPayload", () => {
	test("masks the names and the key, and keeps the length", () => {
		const user = patched(login, 2, "someone-10");
		user.fill(0xab, 13, 45);
		const m = maskFirstPayload(user, { ...names, targetUser: "someone-10" });
		expect(m.payloadHex).toBe(login.toString("hex"));

		const at = plain.indexOf(names.agentUser);
		const last = plain.lastIndexOf(names.agentUser);
		expect(last).toBeGreaterThan(at);
		const named = patched(
			patched(plain, at, "someone-011"),
			last,
			"someone-011",
		);
		expect(
			maskFirstPayload(named, { ...names, agentUser: "someone-011" })
				.payloadHex,
		).toBe(plain.toString("hex"));
	});

	test("a masked payload stays as it is, and empty names are refused", () => {
		for (const p of [login, plain])
			expect(maskFirstPayload(p, names).payloadHex).toBe(p.toString("hex"));
		for (const empty of [{ agentUser: "" }, { targetUser: "" }])
			expect(() => maskFirstPayload(plain, { ...names, ...empty })).toThrow(
				"needs both names",
			);
	});

	test("masks every byte of a name, and only the name", () => {
		/** The read as `name` would send it; the lengths before it change too. */
		const readBy = (name: string) => {
			const n = Buffer.from(name);
			const swap = (b: Buffer, at: number, lengthAt: number) => {
				const head = Buffer.from(b.subarray(0, at));
				head[lengthAt] = (head[lengthAt] ?? 0) + n.length - 11;
				return Buffer.concat([head, n, b.subarray(at + 11)]);
			};
			const body = plain.subarray(4);
			// The last field first, so that the trace keeps its place.
			const last = body.length - 11;
			const trace = body.indexOf("tcp-msg(winbox):");
			return chunk(swap(swap(body, last, last - 1), trace + 16, trace - 2));
		};
		expect(readBy(names.agentUser).equals(plain)).toBe(true);
		const wide = "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9CANARY"; // 12 units, 18 bytes
		// The others also occur elsewhere in the message.
		for (const agentUser of [wide, "M2", "msg", "winbox", "a", "@10.0.2.2"]) {
			const size = Buffer.byteLength(agentUser);
			const { payloadHex } = maskFirstPayload(readBy(agentUser), {
				...names,
				agentUser,
			});
			expect(payloadHex, agentUser).toBe(
				readBy("a".repeat(size)).toString("hex"),
			);
		}
		const user = Buffer.from(wide);
		const wideLogin = Buffer.concat([
			Buffer.from([user.length + 34, 6]),
			user,
			login.subarray(12),
		]);
		const masked = maskFirstPayload(wideLogin, { ...names, targetUser: wide });
		expect(
			Buffer.from(masked.payloadHex, "hex").toString("latin1", 2, 20),
		).toBe("u".repeat(18));
	});

	test("refuses everything but the two known messages, quoting nothing", () => {
		const secret = "Unlisted-Pass";
		const extra = Buffer.concat([
			plain.subarray(4),
			// key 0x000008, short string: a password field nobody listed
			Buffer.from([8, 0, 0, 0x21, secret.length]),
			Buffer.from(secret),
		]);
		const command = Buffer.from(plain);
		command.writeUInt32LE(2001, plain.indexOf("0d00fe00", 0, "hex"));
		const refused: Record<string, Buffer> = {
			"an extra field": chunk(extra),
			"another command": command,
			"text in place of the trace": patched(
				plain,
				plain.indexOf("msg-proxy"),
				secret,
			),
			"another user": patched(login, 2, "Unlisted-P"),
			"a longer login": Buffer.concat([
				Buffer.from([login.length + 11, 6]),
				login.subarray(2),
				Buffer.from(secret),
			]),
			"no M2": chunk(Buffer.from(secret)),
			"the 05 framing": Buffer.concat([
				Buffer.from([secret.length, 5]),
				Buffer.from(secret),
			]),
			"part of a chunk": plain.subarray(0, -1),
			"two bytes": Buffer.from([0, 1]),
			"three bytes": Buffer.from([1, 1, 0]),
			nothing: Buffer.alloc(0),
		};
		for (const [name, p] of Object.entries(refused)) {
			let message = "accepted";
			try {
				maskFirstPayload(p, names);
			} catch (e) {
				message = (e as Error).message;
			}
			expect(message, name).toStartWith("maskFirstPayload: ");
			expect(message).not.toContain("Unlisted");
		}
	});
});
