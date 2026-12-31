import { describe, expect, test } from "bun:test";
import {
	clockOffset,
	type Link,
	type Message,
	requestsTo,
} from "../../proof/w4-lifetime/client-side.ts";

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
	test("finds it whichever tenth of the handshakes is missing", () => {
		const many = Array.from({ length: 100 }, (_, i) => i * 17 + ((i * i) % 97));
		const of = many.map((t) => ({ ...(links[0] as Link), asked: t }));
		for (let k = 0; k < 10; k++) {
			const some = many.filter((_, i) => i % 10 !== k).map((t) => t + 1000);
			expect(clockOffset(some, of)).toBe(1000);
		}
	});
	test("refuses two offsets that both fit", () => {
		const both = [...at(1000).slice(1), ...at(1500)];
		expect(() => clockOffset(both, links)).toThrow("do not match");
	});
	test("refuses when too few requests have a handshake", () => {
		expect(() => clockOffset(at(1000).slice(3), links)).toThrow("do not match");
	});
});

describe("requestsTo", () => {
	const message = (
		direction: "tx" | "rx",
		t: number,
		fields: Record<string, unknown>,
	): Message => ({
		direction,
		session: "s",
		at: t,
		decode: {
			entries: Object.entries(fields).map(([key, value]) => ({ key, value })),
		},
	});
	const link = { ...(links[0] as Link), id: 0x305, answered: 0 };
	const ask = (t: number, id: number) =>
		message("tx", t, { "0xff0001": [2, 0x305, 24, 1], "0xff0006": id });
	const refusal = (t: number) =>
		message("rx", t, { "0xff0002": [2, 0x305, 24, 1], "0xff0008": 0xfe0002 });
	const outcomes = (messages: Message[]) =>
		requestsTo(messages, link).map((x) => [x.outcome, x["after ms"]]);

	test("tells a reply, a late one and a refusal without an id apart", () => {
		const reply = (t: number) => message("rx", t, { "0xff0006": 1 });
		expect(outcomes([ask(0, 1), reply(5)])).toEqual([["ok", 5]]);
		expect(outcomes([ask(0, 1), reply(4000)])).toEqual([["no answer", null]]);
		expect(outcomes([ask(0, 1), refusal(5)])).toEqual([["refused", 5]]);
		expect(
			outcomes([ask(0, 1), ask(1, 2), refusal(5)]).map((x) => x[0]),
		).toEqual(["unclear", "unclear"]);
	});
});
