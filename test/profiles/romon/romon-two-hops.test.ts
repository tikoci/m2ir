// RoMON frames through a router in the middle.
//
// Schema under test: physical/romon.yaml `discovery`, `data` and `hop`,
// profiles/romon/profile.yaml `hops`, `layouts`, `records` and `datagrams`.
// The frames come from the R4 lab on 7.25.3. Checked against what the lab set
// (ids, port costs) and what /tool/romon/discover printed, not against names.

import { describe, expect, test } from "bun:test";
import {
	decodeFrame,
	namedRecords,
	physical,
	profile,
	readFixture,
	repoPath,
	type Struct,
	sentOver,
} from "./romon-frames";

interface Row {
	case: string;
	link: "l1" | "l2";
	seq: number;
	direction: "tx" | "rx";
	frameHex: string;
}
const fixture = readFixture<Row>("fixtures/romon/7.25.3-two-hops.jsonl");
const { ids, costs, discover } = fixture.provenance as unknown as {
	ids: Record<"agent" | "middle" | "target", string>;
	costs: Record<string, number>;
	discover: { address: string; cost: string; path: string[] }[];
};
const rows = fixture.records.map((r) => {
	const frame = decodeFrame(r.frameHex);
	return { ...r, frame, hops: frame.body["hops"] as Struct[] };
});
type Seen = (typeof rows)[number];
const asked = rows.filter((r) => r.case.startsWith("discover"));
const pinged = rows.filter((r) => r.case.startsWith("ping"));
const routesOf = (r: Seen) =>
	namedRecords(r.frame.body)
		.filter((x) => x.name === "route")
		.map((x) => x.value as Struct);
/** True for a frame on its way from the agent. */
const outbound = (r: Seen) => (r.link === "l1") === (r.direction === "tx");

/** The one frame of a case on a link, by direction. */
function pingOf(name: string, link: "l1" | "l2", out: boolean): Seen {
	const hit = pinged.find(
		(r) => r.case === name && r.link === link && outbound(r) === out,
	);
	if (!hit) throw new Error(`no ${name} on ${link}`);
	return hit;
}

describe("romon data over two hops", () => {
	test("the ids are the two ends on both links", () => {
		expect(pinged.length).toBe(12);
		for (const r of pinged)
			expect([r.frame.body["first-id"], r.frame.body["second-id"]]).toEqual(
				outbound(r) ? [ids.agent, ids.target] : [ids.target, ids.agent],
			);
	});

	test("the router in the middle moves the index and writes the way back", () => {
		for (const name of ["ping of 32", "ping of 1429"])
			for (const out of [true, false]) {
				const [first, second] = (out ? ["l1", "l2"] : ["l2", "l1"]) as [
					"l1" | "l2",
					"l1" | "l2",
				];
				const before = pingOf(name, first, out);
				const after = pingOf(name, second, out);
				expect([before, after].map((r) => r.frame.body["hop-index"])).toEqual([
					0, 1,
				]);
				// A hop ahead holds the next router's MAC.
				expect(before.hops[0]?.["mac"]).toBe(before.frame.destination);
				expect(after.hops[1]?.["mac"]).toBe(after.frame.destination);
				// A used one holds the MAC the frame came from.
				expect(after.hops[0]?.["mac"]).toBe(before.frame.source);
				expect(after.hops[1]).toEqual(before.hops[1] as Struct);
			}
	});

	test("interface ids are big-endian numbers of the router that writes them", () => {
		const idsOf = (link: "l1" | "l2", out: boolean) =>
			pingOf("ping of 32", link, out).hops.map((h) => h["interface-id"]);
		// ether2 is 5 and ether3 is 6 on every router.
		expect(idsOf("l1", true)).toEqual([5, 6]);
		expect(idsOf("l2", true)).toEqual([5, 6]);
		expect(idsOf("l2", false)).toEqual([5, 5]);
		expect(idsOf("l1", false)).toEqual([6, 5]);
	});

	test("what the target sends back is the list it got, turned around", () => {
		const got = pingOf("ping of 32", "l2", true);
		const answer = pingOf("ping of 32", "l2", false);
		// The last hop is still ahead in the frame the target got.
		expect(answer.hops[1]).toEqual(got.hops[0] as Struct);
		expect(answer.hops[0]?.["mac"]).toBe(got.frame.source);
	});

	test("padding is there for an even number of hops, and zero", () => {
		const padding = physical.structure["data"]?.seq.find(
			(i) => i.name === "padding",
		);
		expect(padding?.["present-when"]).toEqual({
			field: "hop-count",
			mask: 1,
			equals: 0,
		});
		for (const r of pinged) expect(r.frame.body["padding"]).toBe("0000");
		const one = readFixture<Row>("fixtures/romon/7.25.3-ping.jsonl").records[0];
		expect(decodeFrame(one?.frameHex ?? "").body["padding"]).toBeUndefined();
	});

	test("one byte more than fits goes in two pieces, the same on both links", () => {
		const { whole, cut } = sentOver(2);
		for (const link of ["l1", "l2"] as const)
			for (const out of [true, false]) {
				const parts = pinged.filter(
					(r) =>
						r.case === "ping of 1429" && r.link === link && outbound(r) === out,
				);
				const bytes = parts.map(
					({ frame: { body } }) =>
						(body["payload"] as string).length / 2 +
						(body["source-port"] === undefined ? 0 : 4),
				);
				expect(bytes).toEqual([cut, whole + 1 - cut]);
				const { bits } = physical.piece;
				expect(parts.map((r) => r.frame.body["piece"])).toEqual([
					bits["is-piece"],
					cut | bits["is-piece"] | bits.last,
				]);
			}
	});

	test("a whole datagram of the limit is not cut", async () => {
		interface Sent {
			from: string;
			bytes: number;
			offset: number;
			flags: number;
		}
		const { cases } = (await Bun.file(
			repoPath("work/2026-11-romon/proof/r4-forwarding/control-hops.json"),
		).json()) as {
			cases: ({ case: string } & Partial<Record<"l1" | "l2", Sent[]>>)[];
		};
		const { whole } = sentOver(2);
		const at = cases.find((c) => c.case === `ping of ${whole - 4}`);
		// Ethernet and RoMON headers, two hops and the padding.
		const bytes = 60 + 2 * 10 + 2 + whole;
		const sent = (from: string) => ({ from, bytes, offset: 0, flags: 0 });
		for (const [link, answerer] of [
			["l1", "middle.ether2"],
			["l2", "target.ether2"],
		] as const)
			expect(
				at?.[link]?.map(({ from, bytes, offset, flags }) => ({
					from,
					bytes,
					offset,
					flags,
				})),
			).toEqual([
				sent(link === "l1" ? "agent.ether2" : "middle.ether3"),
				sent(answerer),
			]);
	});
});

describe("romon discovery over two hops", () => {
	test("each frame follows one layout, and with one hop's all are used", () => {
		const one = readFixture<Row>("fixtures/romon/7.25.3-discovery.jsonl");
		const used = new Set<number>();
		const frames = [
			...asked.map((r) => r.frame),
			...one.records.map((r) => decodeFrame(r.frameHex)),
		];
		for (const frame of frames) {
			const tags = namedRecords(frame.body).map((r) => r.tag);
			const to =
				frame.destination === profile.transport.multicast
					? "multicast"
					: "unicast";
			const fits = profile.layouts.rows.flatMap((l, i) =>
				l.type === frame.type &&
				l["hop-count"] === frame.body["hop-count"] &&
				l.destination === to &&
				l.tags.join() === tags.join()
					? [i]
					: [],
			);
			expect(fits.length).toBe(1);
			used.add(fits[0] ?? -1);
			const nodes = namedRecords(frame.body)
				.filter((r) => r.name === "route")
				.map((r) => (r.value as Struct)["node"]);
			const roles: Record<string, Struct[string] | undefined> = {
				requester: frame.body["first-id"],
				responder: frame.body["second-id"],
				forwarder: ids.middle,
			};
			expect(nodes).toEqual(
				profile.layouts.rows[fits[0] ?? -1]?.route.map((r) => roles[r]) ?? [],
			);
		}
		expect(used.size).toBe(profile.layouts.rows.length);
	});

	test("a flooded request has one flood less and the forwarder's entry", () => {
		const unicast = asked.find(
			(r) => r.frame.type === 1 && r.link === "l1" && r.hops.length === 1,
		);
		const flooded = asked.find(
			(r) =>
				r.link === "l2" && r.frame.destination === profile.transport.multicast,
		);
		expect(unicast?.frame.body["floods-left"]).toBe(1);
		expect(flooded?.frame.body["floods-left"]).toBe(0);
		expect([unicast, flooded].map((r) => r?.frame.body["hop-index"])).toEqual([
			0, 1,
		]);
		const [entry, ...more] = routesOf(flooded as Seen);
		expect(more).toEqual([]);
		expect(entry).toMatchObject({
			node: ids.middle,
			"a-cost": costs["middle ether2"] as number,
			"a-mac": unicast?.frame.destination as string,
			"b-cost": costs["middle ether3"] as number,
			"b-mac": flooded?.frame.source as string,
		});
		expect([entry?.["a-interface-id"], entry?.["b-interface-id"]]).toEqual([
			5, 6,
		]);
		// The way back in the hop, as in a data frame.
		expect(flooded?.hops[0]?.["mac"]).toBe(unicast?.frame.source as string);
	});

	test("the index names the hop a frame is sent by, or none at the end", () => {
		const atEnd: string[] = [];
		for (const { frame, hops, link } of rows) {
			const index = frame.body["hop-index"] as number;
			if (index < hops.length)
				expect(hops[index]?.["mac"]).toBe(frame.destination);
			else {
				expect(index).toBe(hops.length);
				atEnd.push(`${link} type ${frame.type}, ${hops.length} hops`);
			}
		}
		expect(atEnd).toEqual([
			"l1 type 1, 0 hops",
			"l1 type 2, 0 hops",
			"l2 type 1, 1 hops",
			"l2 type 2, 1 hops",
		]);
	});

	test("the middle router changes no hop of a reply", () => {
		for (const count of [1, 2]) {
			const [near, far] = (["l1", "l2"] as const).map((link) =>
				asked.find(
					(r) =>
						r.frame.type === 2 &&
						r.link === link &&
						r.hops.length === count &&
						r.frame.body["second-id"] === ids.target,
				),
			);
			expect(near?.hops).toEqual(far?.hops as Struct[]);
		}
	});

	test("a reply goes back with the index going down", () => {
		const replies = (link: "l1" | "l2") =>
			asked
				.filter(
					(r) =>
						r.frame.type === 2 &&
						r.link === link &&
						r.frame.body["second-id"] === ids.target,
				)
				.map((r) => [r.hops.length, r.frame.body["hop-index"]]);
		expect(replies("l2")).toEqual([
			[1, 1],
			[2, 1],
		]);
		expect(replies("l1")).toEqual([
			[1, 0],
			[2, 0],
		]);
	});

	test("path and cost of the command come from the route entries", () => {
		const [reply] = asked.filter(
			(r) =>
				r.link === "l1" &&
				r.frame.body["second-id"] === ids.target &&
				routesOf(r).length === 2,
		);
		const entries = routesOf(reply as Seen);
		const row = discover.find((d) => d.address === "target");
		const nameOf = (id: unknown) =>
			Object.entries(ids).find(([, v]) => v === id)?.[0];
		expect(entries.map((e) => nameOf(e["node"]))).toEqual(row?.path ?? []);
		const own = costs["agent ether2"] ?? 0;
		const sum = entries.reduce(
			(n, e) => n + (e["a-cost"] as number) + (e["b-cost"] as number),
			own,
		);
		expect(sum).toBe(Number(row?.cost));
	});
});

test("a port with a secret shuts between the last answer and the first silence", async () => {
	const after = "s after the last hello";
	const own = "answers itself";
	for (const run of ["control-hello", "control-hello-rerun"]) {
		const { cases } = (await Bun.file(
			repoPath(`work/2026-11-romon/proof/r4-forwarding/${run}.json`),
		).json()) as { cases: { changes?: Record<string, number>[] }[] };
		const changes = cases[0]?.changes ?? [];
		const times = (answers: number) =>
			changes
				.filter((c) => c[own] === answers)
				.map((c) => c[after] ?? Number.NaN);
		const [open, shut] = [times(2), times(0)];
		expect([open.length, shut.length]).toEqual([2, 2]);
		const limit = profile.authentication["hello-timeout-ms"] / 1000;
		expect(Math.max(...open)).toBeLessThan(limit);
		expect(Math.min(...shut)).toBeGreaterThan(limit);
	}
});
