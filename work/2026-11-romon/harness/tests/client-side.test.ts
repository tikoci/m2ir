import { describe, expect, test } from "bun:test";
import {
	clockOffset,
	type Link,
	linksIn,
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
	test("compares with every other offset, however few votes each bin got", () => {
		// The right offset fits all 100 and its rival 95. The jitter spreads the
		// votes of the right one over three bins, and stray handshakes make 300
		// offsets with more votes than any of these has.
		const many = Array.from(
			{ length: 100 },
			(_, i) => i * 1009 + ((i * i) % 97),
		);
		const of = many.map((t) => ({ ...(links[0] as Link), asked: t }));
		const right = many.map((t, i) => t + 1000 + ((i % 3) - 1) * 0.9);
		const rival = many.slice(5).map((t) => t + 5e6);
		const stray = Array.from({ length: 300 }, (_, k) =>
			many.slice(0, 40).map((t) => t + 1e7 + k * 1e6),
		).flat();
		expect(() => clockOffset([...right, ...rival, ...stray], of)).toThrow(
			"do not match",
		);
		expect(clockOffset([...right, ...stray], of)).toBeCloseTo(1000, 0);
	});
	test("does not trade requests for the middle of the jitter", () => {
		for (const apart of [1.9, 2, 2.000001]) {
			const split = asked.map((t, i) => t + 1000 + (i % 2 ? apart : 0));
			const offset = clockOffset(split, links);
			for (const [i, t] of asked.entries())
				expect(Math.abs((split[i] ?? 0) - t - offset)).toBeLessThan(1.00001);
		}
	});
	test("sees a rival that begins next to the best offset, on both sides", () => {
		for (const side of [-3.5, 3.5]) {
			const rival = at(1000 + side).slice(1);
			expect(() => clockOffset([...at(1000), ...rival], links)).toThrow(
				"do not match",
			);
		}
	});
	test("refuses when too few requests have a handshake", () => {
		expect(() => clockOffset(at(1000).slice(3), links)).toThrow("do not match");
	});
});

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

describe("linksIn", () => {
	const connect = message("tx", 0, { "0xff0007": 2001, "0xff0006": 1 });
	const opened = message("rx", 9, { "0xff0006": 1, "0xfe0001": 0x305 });
	const logout = (t: number, id: number) =>
		message("rx", t, { "0xff0007": 0xfe0014, "0xff0002": [2, id] });

	test("knows a logout by the counter, whatever its low byte", () => {
		for (const id of [0x305, 0x306, 0x300]) {
			const all = [connect, opened, logout(50, id), logout(60, 0x305)];
			expect(linksIn(all).map((l) => l.loggedOut)).toEqual([50]);
		}
		const other = [connect, opened, logout(50, 0x405)];
		expect(linksIn(other)[0]?.loggedOut).toBe(Number.POSITIVE_INFINITY);
	});
});

describe("requestsTo", () => {
	const connect = message("tx", -9, { "0xff0007": 2001, "0xff0006": 9 });
	const opened = message("rx", 0, { "0xff0006": 9, "0xfe0001": 0x305 });
	const link = linksIn([connect, opened])[0] as Link;
	const ask = (t: number, id: number, note?: string): Message => ({
		...message("tx", t, { "0xff0001": [2, 0x305, 24, 1], "0xff0006": id }),
		...(note ? { note } : {}),
	});
	const reply = (t: number, id = 1) => message("rx", t, { "0xff0006": id });
	const refusal = (t: number, more = {}) =>
		message("rx", t, {
			"0xff0002": [2, 0x305, 24, 1],
			"0xff0004": 2,
			"0xff0008": 0xfe0002,
			...more,
		});
	const outcomes = (...messages: Message[]) =>
		requestsTo([connect, opened, ...messages], link).map((x) => [
			x.outcome,
			x["after ms"],
		]);

	test("tells a reply, a late one and a refusal without an id apart", () => {
		expect(outcomes(ask(0, 1), reply(5))).toEqual([["ok", 5]]);
		expect(outcomes(ask(0, 1), reply(4000))).toEqual([["no answer", null]]);
		expect(outcomes(ask(0, 1), refusal(5))).toEqual([["refused", 5]]);
	});
	test("a refusal is unclear while two requests wait, whatever comes later", () => {
		const both = [ask(10, 1), ask(260, 2), refusal(270)];
		expect(outcomes(...both).map((x) => x[0])).toEqual(["unclear", "unclear"]);
		expect(outcomes(...both, reply(300))).toEqual([
			["ok", 290],
			["unclear", null],
		]);
		// Once the first has its reply, only the second still waits.
		expect(outcomes(ask(10, 1), ask(260, 2), reply(265), refusal(270))).toEqual(
			[
				["ok", 255],
				["refused", 10],
			],
		);
	});
	test("an error with a command is not a refusal, as in relay.ts", () => {
		const push = refusal(5, { "0xff0007": 0xfe000b });
		expect(outcomes(ask(0, 1), push)).toEqual([["no answer", null]]);
	});
	test("only requests on the link, by its session and after its reply", () => {
		const other = message("tx", 1, {
			"0xff0001": [13, 0x305],
			"0xff0006": 1,
		});
		expect(outcomes(other, reply(5))).toEqual([]);
		expect(outcomes({ ...ask(1, 1), session: "t" }, reply(5))).toEqual([]);
		const early = [connect, ask(-5, 1), opened, reply(5)];
		expect(requestsTo(early, link)).toEqual([]);
		// A push has no id, and so no reply; neither has a logout.
		const push = message("tx", 1, { "0xff0001": [2, 0x305, 24, 1] });
		const logout = message("rx", 5, {
			"0xff0007": 0xfe0014,
			"0xff0002": [2, 0x305],
		});
		expect(outcomes(push, logout)).toEqual([]);
		expect(() => requestsTo([ask(1, 1)], link)).toThrow("not in these");
	});
	test("a settling request waits 1 s, not 3", () => {
		const settling = ask(0, 1, "early reply, settling");
		expect(outcomes(settling, reply(1500))).toEqual([["no answer", null]]);
		expect(outcomes(settling, reply(900))).toEqual([["ok", 900]]);
	});
});
