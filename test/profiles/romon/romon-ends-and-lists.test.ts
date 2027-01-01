// How RoMON streams end, and what a router with a list of secrets answers.
//
// Schema under test: profiles/romon/profile.yaml, `stream` (lost-peer, reset,
// port-gone, ack-ranges) and `authentication` rules. Two fixtures come from the
// W3 lab on 7.25.3, the one with acks from W5; the answers of the lists are predicted from the rules alone.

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

	test("30 s without a frame of the other end, and the next look ends the stream", () => {
		const [answer, ...rest] = scene("acks unanswered");
		const logout = rest.pop();
		expect([answer?.direction, logout?.direction]).toEqual(["rx", "tx"]);
		expect(rest.map((f) => f.type)).toEqual(["ack", "ack", "ack"]);
		// The logout goes out on another link.
		expect(logout?.link).not.toBe(answer?.link);
		const { "silence-ms": silence, "looked-at-every-ms": look } = lostPeer;
		const end = logout?.tMs ?? 0;
		// Every look but the last sends an ack.
		const looks = [...rest.map((f) => f.tMs), end];
		for (const [i, at] of looks.slice(1).entries())
			expect(Math.abs(at - (looks[i] ?? 0) - look)).toBeLessThan(100);
		const silent = looks.map((at) => at - (answer?.tMs ?? 0));
		expect(silent.findIndex((ms) => ms >= silence)).toBe(looks.length - 1);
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
		const seen = lostPeer["unacknowledged-data"].find((s) => s.port === winbox);
		expect(Math.abs(waited - (seen?.["gave-up-after-ms"] ?? 0))).toBeLessThan(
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

describe("romon streams under fast output", () => {
	const rows = readFixture<{ scene: string; from: string; frameHex: string }>(
		"fixtures/romon/7.25.3-stream-acks.jsonl",
	).records.map((r) => {
		const { body } = decodeFrame(r.frameHex);
		const s = decodeWhole(
			"segment",
			new Uint8Array(Buffer.from(body["payload"] as string, "hex")),
		);
		const type = profile["segment-types"][String(s["type"])];
		const data = Buffer.from(s["data"] as string, "hex");
		return {
			...r,
			type,
			sequence: s["sequence"] as number,
			acknowledgement: s["acknowledgement"] as number,
			data,
		};
	});
	const distance = (from: number, to: number) => (to - from) >>> 0;
	const ranges = (r: (typeof rows)[number]) =>
		decodeWhole(r.type?.data ?? "none", new Uint8Array(r.data))[
			"ranges"
		] as Struct[];

	test("an ack names data past the acknowledged byte in ranges", () => {
		const most = profile.stream["ack-ranges"]["most-seen"];
		const acks = rows.filter((r) => r.type?.name === "ack" && r.data.length);
		const counts = acks.map((r) => ranges(r).length);
		expect(counts).toEqual(acks.map((r) => r.data.length / 8));
		const empty = rows.filter((r) => r.type?.name === "ack" && !r.data.length);
		expect(empty.map(ranges)).toEqual([[], []]);
		expect(counts.slice(0, 3)).toEqual([1, 2, 3]);
		expect(Math.max(...counts)).toBe(most);
		for (const r of acks)
			for (const { start, end } of ranges(r)) {
				const [from, to] = [start, end].map((n) =>
					distance(r.acknowledgement, n as number),
				) as [number, number];
				expect(from).toBeGreaterThan(0);
				expect(to).toBeGreaterThan(from);
				// Far less than a turn of the counter: both are near the ack.
				expect(to).toBeLessThan(0x20000);
			}
	});

	test("a target that gave up answers the next ack with a reset", () => {
		for (const scene of ["reset 1", "reset 2"]) {
			const [asked, reset] = rows.filter((r) => r.scene === scene).slice(-2);
			expect([asked?.from, asked?.type?.name]).toEqual(["agent", "ack"]);
			expect([reset?.from, reset?.type?.name]).toEqual(["target", "reset"]);
			expect([reset?.sequence, reset?.acknowledgement]).toEqual([
				asked?.sequence,
				asked?.acknowledgement,
			]);
			expect(reset?.data.length).toBe(0);
		}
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
			known("shuts-on", "change-of-list-in-force-or-hello-timeout");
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
