import { describe, expect, test } from "bun:test";
import { clockOffset, type Link } from "../../proof/w4-lifetime/client-side.ts";

// Requests at uneven times, so that only one offset fits them all.
const asked = [0, 13, 41, 58, 97, 131, 140, 188, 223, 251];
const links = asked.map(
	(t, i): Link => ({
		id: i,
		note: "",
		asked: t,
		answered: t + 10,
		loggedIn: true,
		reply: { entries: [] },
		loggedOut: Number.POSITIVE_INFINITY,
	}),
);
const at = (offset: number) => asked.map((t) => t + offset);

describe("clockOffset", () => {
	test("finds the offset, also when the first link has no handshake", () => {
		expect(clockOffset([...at(1000), 4000], links)).toBe(1000);
		expect(clockOffset([...at(1000).slice(1), 4000], links)).toBe(1000);
	});
	test("refuses two offsets that both fit", () => {
		const both = [...at(1000).slice(1), ...at(1500)];
		expect(() => clockOffset(both, links)).toThrow("do not match");
	});
	test("refuses when too few requests have a handshake", () => {
		expect(() => clockOffset(at(1000).slice(3), links)).toThrow("do not match");
	});
});
