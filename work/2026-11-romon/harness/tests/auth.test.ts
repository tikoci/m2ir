import { describe, expect, test } from "bun:test";
import { frameHmac, readAuth, seal } from "../auth.ts";

// A made-up 50-byte frame; the digest is from Python's hmac module, not this code.
const FRAME = Buffer.from(
	`020000000002020000000001${"88bf"}0401003200000000000000090000000000000000000000000000000000000000000000aa`,
	"hex",
);
const KEY = "example-key";
const DIGEST = "66a6bf4f590c6e9f4e3b1fe4e3b23119";

describe("RoMON frame authentication", () => {
	test("the digest matches an independent HMAC-MD5", () => {
		expect(FRAME.length).toBe(50);
		expect(frameHmac(FRAME, KEY).toString("hex")).toBe(DIGEST);
	});
	test("the digest field itself is not covered", () => {
		const b = Buffer.from(FRAME);
		b.fill(0xff, 26, 42);
		expect(frameHmac(b, KEY).toString("hex")).toBe(DIGEST);
	});
	test("seal sets the flag, the sequence and a digest that readAuth finds", () => {
		const b = seal(FRAME, 0x1_0000_0002n, KEY);
		expect(readAuth(b, { other: "x".repeat(9), mine: KEY })).toEqual({
			hashed: true,
			sequence: 0x1_0000_0002n,
			key: "mine",
		});
		b[49] = 0xab;
		expect(readAuth(b, { mine: KEY }).key).toBe("no known secret");
	});
	test("a frame that ends inside the header is refused", () => {
		expect(() => readAuth(FRAME.subarray(0, 41), {})).toThrow("41 B");
		expect(readAuth(FRAME.subarray(0, 42), {}).key).toBe("zero");
	});
	test("an empty digest is not an unknown secret", () => {
		expect(readAuth(FRAME, { mine: KEY }).key).toBe("zero");
	});
});
