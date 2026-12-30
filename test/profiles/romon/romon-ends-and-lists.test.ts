// How RoMON streams end, and what a router with a list of secrets answers.
//
// Schema under test: profiles/romon/profile.yaml, `stream` (lost-peer, reset,
// port-gone) and `authentication` rules. Both fixtures come from the W3 lab on
// 7.25.3; the answers of the lists are predicted from the rules alone.

import { describe, expect, test } from "bun:test";
import {
	decodeFrame,
	decodeWhole,
	profile,
	readFixture,
	type Struct,
} from "./romon-frames";

interface EndRecord {
	scene: string;
	direction: "tx" | "rx";
	tMs: number;
	frameHex: string;
}
const { "lost-peer": lostPeer, "port-gone": portGone } = profile.stream;
const winbox = Number(
	Object.entries(profile.ports).find(([, p]) => p.name === "winbox")?.[0],
);

const frames = readFixture<EndRecord>(
	"fixtures/romon/7.25.3-stream-ends.jsonl",
).records.map((r) => {
	const { body } = decodeFrame(r.frameHex);
	const payload = Buffer.from(body["payload"] as string, "hex");
	const segment: Struct | null = payload.length
		? decodeWhole("segment", new Uint8Array(payload))
		: null;
	const [from, to] = [body["source-port"], body["destination-port"]];
	return {
		...r,
		from,
		to,
		/** The port on the agent's side: one per link. */
		link: r.direction === "tx" ? from : to,
		segment,
		type: segment
			? (profile["segment-types"][String(segment["type"])]?.name ?? "unknown")
			: "none",
		data: (segment?.["data"] as string | undefined) ?? "",
	};
});
const scene = (name: string) => {
	const rows = frames.filter((f) => f.scene === name);
	if (!rows.length) throw new Error(`no scene ${name}`);
	return rows;
};

describe("romon stream ends", () => {
	test("every segment type has a name", () => {
		expect(frames.length).toBe(29);
		expect(frames.filter((f) => f.type === "unknown")).toEqual([]);
	});

	test("an ack without an answer ends the stream 30 s later", () => {
		const [answer, ...rest] = scene("acks unanswered");
		const logout = rest.pop();
		expect([answer?.direction, logout?.direction]).toEqual(["rx", "tx"]);
		expect(rest.map((f) => f.type)).toEqual(["ack", "ack", "ack"]);
		// The logout goes out on another link.
		expect(logout?.link).not.toBe(answer?.link);
		const waited = (logout?.tMs ?? 0) - (rest[0]?.tMs ?? 0);
		expect(Math.abs(waited - lostPeer["unanswered-ack-ms"])).toBeLessThan(100);
	});

	test("data without an ack is resent and ends the stream after 5.7 s", () => {
		const [answer, ...rest] = scene("data unanswered");
		const logout = rest.pop();
		expect(rest.length).toBe(11);
		// One message, sent again and again.
		expect(new Set(rest.map((f) => f.segment?.["sequence"])).size).toBe(1);
		for (const f of rest)
			expect([f.type, f.link]).toEqual(["data", answer?.link]);
		expect(logout?.link).not.toBe(answer?.link);
		const waited = (logout?.tMs ?? 0) - (rest[0]?.tMs ?? 0);
		expect(Math.abs(waited - lostPeer["unacknowledged-data-ms"])).toBeLessThan(
			150,
		);
	});

	test("a reset repeats the numbers of the segment it answers", () => {
		const [asked, reset] = scene("reset");
		expect([asked?.type, reset?.type]).toEqual(["data", "reset"]);
		expect([asked?.direction, reset?.direction]).toEqual(["tx", "rx"]);
		for (const n of ["sequence", "acknowledgement"])
			expect(reset?.segment?.[n]).toBe(asked?.segment?.[n] as number);
		expect(reset?.data).toBe("");
	});

	test("a segment for a port that is gone gets a frame without payload", () => {
		const rows = scene("port gone");
		expect(rows.map((f) => f.direction)).toEqual(["rx", "tx", "rx", "tx"]);
		for (const [i, f] of rows.entries()) {
			if (f.direction !== "tx") continue;
			const asked = rows[i - 1];
			expect(f.segment).toBeNull();
			expect(portGone.payload).toBe("none");
			expect(f.from).toBe(
				(asked?.to as number) + portGone["source-port-offset"],
			);
			expect([asked?.from, f.to]).toEqual([winbox, winbox]);
		}
	});

	test("the low byte of a link id picks the framing of one message", () => {
		// The second byte of a message is its framing tag. This link is a 06 one.
		const tags = scene("low byte").map((f) => f.data.slice(2, 4));
		expect(tags).toEqual(["06", "06", "06", "01", "05"]);
		expect(new Set(scene("low byte").map((f) => f.link)).size).toBe(1);
	});
});

interface ListRecord {
	arrangement: string;
	global: string[];
	port: string[];
	hello: string | null;
	frame: { fits: string | null; hashed: 0 | 1 };
	answer: string | null;
}
const EMPTY = "";
const lists = readFixture<ListRecord>(
	"fixtures/romon/7.25.3-secret-lists.jsonl",
).records;

/**
 * What the router answers to each frame, from the rules. A word that this
 * reader does not know is an error, so the YAML cannot change unnoticed.
 */
function predict(rules: Record<string, string>): (string | null)[] {
	const known = (rule: string, word: string) => {
		if (rules[rule] !== word) throw new Error(`${rule}: ${rules[rule]}`);
		return true;
	};
	let list: string[] | null = null;
	let open = false;
	return lists.map((r) => {
		known("list-in-force", "port-list-if-set");
		const inForce = r.port.length ? r.port : r.global;
		if (JSON.stringify(inForce) !== JSON.stringify(list)) {
			known("shuts-on", "change-of-list-in-force");
			open = false;
		}
		list = inForce;
		known("accepts", "any-entry");
		if (r.hello && list.includes(r.hello)) {
			known("opens-on", "accepted-hello");
			open = true;
		}
		const plainOk =
			(!list.length && known("no-list", "plain-frames")) ||
			(list.includes(EMPTY) && known("empty-entry", "plain-frames"));
		// Without an empty entry the router waits for a hello.
		if (!plainOk && !open && known("waits", "list-without-empty-entry"))
			return null;
		const plain = r.frame.hashed === 0 && known("hashed-0", "plain-frame");
		const accepted = plain ? plainOk : list.includes(r.frame.fits ?? EMPTY);
		if (!accepted) return null;
		known("sends-with", "first-entry");
		return list[0] || "zero";
	});
}

describe("romon lists of secrets", () => {
	const { rules } = profile.authentication;

	test("the rules predict every answer", () => {
		expect(lists.length).toBe(108);
		expect(predict(rules)).toEqual(lists.map((r) => r.answer));
	});

	test("the fixture has answers and silence for each kind of list", () => {
		const kinds = (answered: boolean) =>
			new Set(
				lists
					.filter((r) => (r.answer !== null) === answered)
					.map((r) => JSON.stringify(r.port.length ? r.port : r.global)),
			);
		expect([...kinds(true)].sort()).toEqual([...kinds(false)].sort());
		expect(kinds(true).size).toBe(6);
	});

	test("a changed rule is refused", () => {
		for (const rule of Object.keys(rules))
			expect(() => predict({ ...rules, [rule]: "other" })).toThrow(rule);
	});
});
