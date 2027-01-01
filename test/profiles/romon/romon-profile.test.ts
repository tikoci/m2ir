// RoMON canonical YAML: replay of the pilot's frames.
//
// Schema under test: physical/romon.yaml and profiles/romon/profile.yaml.
// Secrets: leg R3, frames with their digests blanked.
// Bytes: fixtures/romon/, built by work/2026-11-romon/make-fixtures.ts.
//
// The decoder (./romon-frames.ts) takes offsets and names from the YAML. What
// the names are checked against is independent of it: the /tool/romon/discover
// row the router printed in the same step, and the arithmetic of the stream.

import { describe, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { decodeFixtureEntries, findEntry } from "../winbox-ipc/m2-replay";
import {
	decodeFrame,
	decodeValue,
	decodeWhole,
	type Frame,
	type NamedRecord,
	namedRecords,
	physical,
	profile,
	readFixture,
	repoPath,
	type Scoped,
	type Struct,
} from "./romon-frames";

interface DiscoveryRecord {
	step: string;
	seq: number;
	direction: "tx" | "rx";
	frameHex: string;
	cli: Record<string, string>;
	source: string;
}
interface StreamRecord {
	capture: number;
	stream: string;
	seq: number;
	direction: "tx" | "rx";
	tMs: number;
	frameHex: string;
}

const discovery = readFixture<DiscoveryRecord>(
	"fixtures/romon/7.25.3-discovery.jsonl",
);
const streams = readFixture<StreamRecord>(
	"fixtures/romon/7.25.3-streams.jsonl",
);

const firstPayloads = readFixture<{ stream: string; payloadHex: string }>(
	"fixtures/romon/7.25.3-first-payloads.jsonl",
);

const messageType = (f: Frame) => {
	const t = profile["message-types"][String(f.type)];
	if (!t) throw new Error(`message type ${f.type} is not in the profile`);
	return t;
};
const typeNamed = (name: string) => {
	const hit = Object.entries(profile["message-types"]).find(
		([, t]) => t.name === name,
	);
	if (!hit) throw new Error(`no message type ${name}`);
	return Number(hit[0]);
};
const recordValue = (records: NamedRecord[], name: string) =>
	records.find((r) => r.name === name)?.value;
const routesOf = (records: NamedRecord[]) =>
	records.filter((r) => r.name === "route").map((r) => r.value as Struct);

/** RouterOS prints 9m2s; hours and above did not occur. */
function seconds(uptime: string): number {
	const m = /^(?:(\d+)m)?(?:(\d+)s)?$/.exec(uptime);
	if (!m) throw new Error(`uptime ${uptime}`);
	return Number(m[1] ?? 0) * 60 + Number(m[2] ?? 0);
}

const frames = discovery.records.map((r) => {
	const frame = decodeFrame(r.frameHex);
	return { ...r, frame, records: namedRecords(frame.body) };
});
/** Replies to the agent, which printed the CLI row. */
const agentReplies = frames.filter(
	(f) => f.frame.type === typeNamed("discover-reply") && f.direction === "rx",
);

describe("romon schema shape", () => {
	test("physical and profile agree on scope, EtherType and structures", () => {
		expect(profile.transport.ethertype).toBe(physical.transport.ethertype);
		expect(profile.scope["versions-observed"]).toEqual(
			physical.scope["versions-observed"],
		);
		for (const f of [discovery, streams])
			expect(profile.scope["versions-observed"]).toContain(
				f.provenance.routeros_version,
			);
		const body = physical.structure["frame"]?.seq.find(
			(i) => i.name === "body",
		);
		expect(
			Object.fromEntries(
				Object.entries(profile["message-types"]).map(([k, t]) => [k, t.body]),
			),
		).toEqual(body?.cases ?? {});
		for (const r of Object.values(profile.records))
			if (r.struct) {
				expect(physical.structure[r.struct]?.size).toBe(r.length as number);
				const names = physical.structure[r.struct]?.seq
					.filter((i) => !i.unexplained)
					.map((i) => i.name);
				expect(Object.keys(r.fields ?? {})).toEqual(names ?? []);
			}
	});

	test("every entry names its versions, and evidence files exist", () => {
		const scoped: Scoped[] = [
			...Object.values(profile["message-types"]),
			...Object.values(profile.records),
			...Object.values(profile.ports),
			...Object.values(profile["segment-types"]),
			profile.layouts,
			profile.datagrams,
			physical.piece,
			profile.authentication,
			profile.stream,
		];
		expect(scoped.length).toBeGreaterThanOrEqual(14);
		for (const s of scoped) {
			expect(s.evidence?.length ?? 0).toBeGreaterThan(0);
			for (const v of s["versions-seen"])
				expect(profile.scope["versions-observed"]).toContain(v);
		}
		for (const rel of ["physical/romon.yaml", "profiles/romon/profile.yaml"]) {
			const text = readFileSync(repoPath(rel), "utf8");
			const paths = text.match(/(?:work|fixtures)\/[\w./-]+\.(?:jsonl?|yaml)/g);
			expect(paths?.length).toBeGreaterThan(5);
			for (const p of paths ?? []) expect(existsSync(repoPath(p))).toBe(true);
			// A path the pattern above would skip.
			expect(text).not.toMatch(/(?<!\/)\bproof\//);
		}
	});

	test("a declared size that its fields do not add up to is refused", () => {
		const { hop } = physical.structure;
		if (!hop?.size) throw new Error("hop has no size");
		const { size } = hop;
		const withHop = streams.records[0]?.frameHex ?? "";
		try {
			hop.size = size + 1;
			expect(() => decodeFrame(withHop)).toThrow("hop took 10 B, not 11");
		} finally {
			hop.size = size;
		}
		expect(decodeFrame(withHop).body["hop-count"]).toBe(1);
	});

	test("bytes nobody has explained are named after their offset only", () => {
		for (const { seq } of Object.values(physical.structure))
			for (const item of seq)
				expect(/unexplained-\d+$/.test(item.name)).toBe(
					item.unexplained === true,
				);
	});
});

describe("romon discovery frames", () => {
	test("all decode, and each follows one layout", () => {
		expect(frames.length).toBe(50);
		const used = new Set<number>();
		for (const { frame, records } of frames) {
			const i = profile.layouts.rows.findIndex(
				(l) =>
					l.type === frame.type &&
					l["hop-count"] === frame.body["hop-count"] &&
					!l.route.includes("forwarder"),
			);
			const layout = profile.layouts.rows[i];
			if (!layout) throw new Error("no layout for this frame");
			used.add(i);
			expect(records.map((r) => r.tag)).toEqual(layout.tags);
			expect(frame.destination === profile.transport.multicast).toBe(
				layout.destination === "multicast",
			);
			// Which id is whose comes from the message type's entry.
			const t = messageType(frame);
			const id = new Map([
				[t["first-id"], frame.body["first-id"]],
				[t["second-id"], frame.body["second-id"]],
			]);
			expect(routesOf(records).map((r) => r["node"] as string)).toEqual(
				layout.route.map((role) => id.get(role) as string),
			);
		}
		const oneHop = profile.layouts.rows.filter(
			(l) => l["hop-count"] < 2 && !l.route.includes("forwarder"),
		);
		expect(used.size).toBe(oneHop.length);
	});

	test("no record tag is unknown, and the unseen ones are absent", () => {
		const tags = new Set(frames.flatMap((f) => f.records.map((r) => r.tag)));
		const unseen = profile["records-not-seen"].tags;
		expect([...tags, ...unseen].map(String).sort()).toEqual(
			Object.keys(profile.records),
		);
		for (const t of unseen) expect(tags.has(t)).toBe(false);
	});

	test("a request asks everyone, a reply keeps the requester first", () => {
		for (const { frame, direction } of frames) {
			const t = messageType(frame);
			if (t.name === "discover-request") {
				expect(frame.body["second-id"]).toBe(t["second-id"] as string);
				continue;
			}
			// The reply comes from the router that did not ask.
			const request = frames.find(
				(f) =>
					f.frame.type === typeNamed("discover-request") &&
					f.direction !== direction,
			);
			expect(t["first-id"]).toBe("requester");
			expect(frame.body["first-id"]).toBe(
				request?.frame.body["first-id"] as string,
			);
		}
	});

	test("replies carry what /tool/romon/discover printed", () => {
		expect(agentReplies.length).toBe(24);
		// The columns with one value of the answering router.
		expect(
			Object.values(profile.records).flatMap((r) => r["discover-field"] ?? []),
		).toEqual(["identity", "version", "board", "uptime"]);
		for (const { frame, records, cli } of agentReplies) {
			expect(frame.body["second-id"]).toBe(cli["address"]?.toLowerCase() ?? "");
			for (const def of Object.values(profile.records)) {
				const column = def["discover-field"];
				if (!column) continue;
				const [shown, sent] = [
					cli[column] ?? "",
					recordValue(records, def.name),
				];
				if (def.name === "uptime")
					expect(
						Math.abs((sent as number) - seconds(shown)),
					).toBeLessThanOrEqual(1);
				else if (def.name === "version") {
					const b = Buffer.from(sent as string, "hex");
					expect(`${b[0]}.${b[1]}.${b[3]}`).toBe(shown);
				} else expect(sent).toBe(shown);
			}
		}
	});

	test("the CLI cost is the requester's b-cost plus the responder's a-cost", () => {
		const both = agentReplies.filter((f) => routesOf(f.records).length === 2);
		expect(both.length).toBe(12);
		const seen = new Set<string>();
		for (const { records, cli } of both) {
			const [requester, responder] = routesOf(records) as [Struct, Struct];
			const [b, a] = [requester["b-cost"], responder["a-cost"]] as number[];
			expect((b ?? 0) + (a ?? 0)).toBe(Number(cli["cost"]));
			expect([requester["a-cost"], responder["b-cost"]]).toEqual([0, 0]);
			seen.add(`${b}+${a}`);
		}
		expect([...seen].sort()).toEqual(["100+100", "100+1234", "777+100"]);
	});

	test("in 4 of 12 windows a unicast request is ahead of the flood's answer", () => {
		let [early, first] = [0, 0];
		const steps = new Set(frames.map((f) => f.step));
		for (const step of steps) {
			const at = (type: string, hops: number) =>
				frames.find(
					(f) =>
						f.step === step &&
						f.frame.type === typeNamed(type) &&
						f.frame.body["hop-count"] === hops &&
						(type === "discover-request") === (f.direction === "tx"),
				)?.seq ?? Number.NaN;
			if (at("discover-request", 1) < at("discover-reply", 0)) early++;
			if (at("discover-request", 1) < at("discover-request", 0)) first++;
		}
		expect([early, first]).toEqual([4, 1]);
	});

	test("a changed RoMON id moves the ids and no interface MAC", () => {
		const reply = (step: string) => {
			const f = agentReplies.find(
				(x) => x.step === step && routesOf(x.records).length === 2,
			);
			if (!f) throw new Error(`no reply in ${step}`);
			const responder = routesOf(f.records)[1] as Struct;
			return {
				id: f.frame.body["second-id"],
				node: responder["node"],
				mac: responder["a-mac"],
				source: f.frame.source,
			};
		};
		const [before, after] = [reply("unchanged-1"), reply("target-romon-id=B")];
		expect(after.id).not.toBe(before.id as string);
		expect(after.node).toBe(after.id as string);
		expect(after.mac).toBe(before.mac as string);
		expect(after.source).toBe(before.source);
	});
});

const streamFrames = streams.records.map((r) => {
	const frame = decodeFrame(r.frameHex);
	const port = [frame.body["source-port"], frame.body["destination-port"]]
		.map((p) => profile.ports[String(p)])
		.find(Boolean);
	if (!port) throw new Error("no known port");
	const payload = Buffer.from(frame.body["payload"] as string, "hex");
	const segment = decodeWhole(port.payload, new Uint8Array(payload));
	return {
		...r,
		frame,
		type: profile["segment-types"][String(segment["type"])]?.name,
		sequence: segment["sequence"] as number,
		acknowledgement: segment["acknowledgement"] as number,
		bytes: (segment["data"] as string).length / 2,
	};
});

describe("romon frames of both kinds", () => {
	test("a hop's MAC is the frame's Ethernet destination on one hop", () => {
		const hops = [...frames, ...streamFrames].flatMap(({ frame }) =>
			(frame.body["hops"] as Struct[]).map((h) => [
				h["mac"] as string,
				frame.destination,
			]),
		);
		expect(hops.length).toBe(24 + 90);
		for (const [mac, destination] of hops) expect(mac).toBe(destination ?? "");
	});
});

describe("romon data frames", () => {
	/** The target's RoMON id as the client gave it in command 2001. */
	const asked = readFixture<{
		request?: { source: string; entries: { key: string; value: unknown }[] };
	}>("fixtures/winbox-ipc/7.25.3-romon-connect.jsonl").records;

	test("the sender's RoMON id comes first, then the receiver's", () => {
		const t = profile["message-types"][String(typeNamed("data"))];
		const roles = [t?.["first-id"], t?.["second-id"]];
		// Capture 2 is the run of the supplement.
		const targets = new Set(
			asked
				.filter((r) => r.request?.source.includes("supplement"))
				.map((r) => {
					const id = r.request?.entries.find((e) => e.key === "0x000004");
					return String(id?.value).replace("hex:", "");
				}),
		);
		expect(targets.size).toBe(1);
		const target = String([...targets][0]);
		// Its ether1 MAC, which RouterOS took as the id after that boot:
		// proof/l0-lab/control-captures.json.
		const agent = "02f956a33a0c";
		const later = streamFrames.filter((f) => f.capture === 2);
		expect(later.length).toBe(32);
		for (const { frame, direction } of later) {
			const ids = { sender: agent, receiver: target };
			if (direction === "rx") [ids.sender, ids.receiver] = [target, agent];
			const both = [frame.body["first-id"], frame.body["second-id"]].map(
				String,
			);
			expect(both.map((id) => id.replaceAll(":", ""))).toEqual(
				roles.map((r) => ids[r as keyof typeof ids]),
			);
			for (const id of both)
				expect([frame.source, frame.destination]).not.toContain(id);
		}
	});

	test("a stream starts with a WinBox chunk", () => {
		const tags = firstPayloads.records.map(({ stream, payloadHex }) => {
			const p = Buffer.from(payloadHex, "hex");
			expect(p[0]).toBe(p.length - 2);
			if (p[1] === 6) {
				// user, 00, 32-byte public key, parity
				const zero = p.indexOf(0, 2);
				expect(zero).toBe(p.length - 34);
				expect(p.toString("latin1", 2, zero)).toMatch(/^u+$/);
				expect(p.toString("hex", zero + 1, p.length - 1)).toMatch(/^0+$/);
			} else {
				expect(p.readUInt16BE(2)).toBe(p.length - 4);
				expect(p.toString("latin1", 4, 6)).toBe("M2");
				const entries = decodeFixtureEntries(p.toString("hex", 4));
				expect(findEntry(entries, "0xff000a")?.value).toMatch(/^a+$/);
				expect(findEntry(entries, "0xff001c")?.value).toEqual([
					expect.stringMatching(/^tcp-msg\(winbox\):a+@10\.0\.2\.2$/),
					"msg-proxy-7.25.3",
				]);
			}
			expect(Number.parseInt(stream, 16)).toBe(p[1] ?? -1);
			// The same two bytes and size as the first data segment on the wire.
			const wire = streamFrames.find(
				(f) => f.capture === 1 && f.stream === stream && f.type === "data",
			);
			expect(wire?.bytes).toBe(p.length);
			expect(wire?.frame.body["payload"]).toStartWith(
				`${(wire?.frame.body["payload"] as string).slice(0, 20)}${payloadHex.slice(0, 4)}`,
			);
			return p[1];
		});
		expect(tags).toEqual([6, 1]);
	});
});

describe("romon streams", () => {
	const keys = [
		...new Set(streamFrames.map((f) => `${f.capture} ${f.stream}`)),
	];
	const rowsOf = (key: string) =>
		streamFrames.filter((f) => `${f.capture} ${f.stream}` === key);

	test("each opens with connect, accept, ack", () => {
		expect(keys.length).toBe(6);
		for (const k of keys)
			expect(
				rowsOf(k)
					.slice(0, 3)
					.map((f) => `${f.direction} ${f.type}`),
			).toEqual(["tx connect", "rx accept", "tx ack"]);
	});

	test("sequence and acknowledgement count payload bytes", () => {
		for (const k of keys) {
			const rows = rowsOf(k);
			const first = { tx: rows[0]?.sequence ?? 0, rx: rows[1]?.sequence ?? 0 };
			const next = { ...first };
			rows.forEach((f, i) => {
				const other = f.direction === "tx" ? "rx" : "tx";
				if (f.type === "connect") expect(f.acknowledgement).toBe(0);
				else if (f.type === "close") {
					expect(f.sequence).toBe(first[f.direction]);
					expect(f.acknowledgement).toBe(first[other]);
				} else {
					expect(f.acknowledgement).toBe(next[other]);
					if (f.type === "data") {
						expect(f.sequence).toBe(next[f.direction]);
						next[f.direction] += f.bytes;
					} else if (f.type === "ack")
						expect(f.sequence).toBe(i === 2 ? first.tx : 0);
				}
				expect(f.bytes > 0).toBe(f.type === "data");
			});
		}
	});

	test("each side keeps a stream alive with an ack every 10 s", () => {
		const long = keys.filter((k) => rowsOf(k).some((f) => f.tMs > 9_900));
		expect(long.length).toBe(5);
		for (const k of long)
			for (const direction of ["tx", "rx"])
				expect(
					rowsOf(k).some(
						(f) =>
							f.direction === direction &&
							f.type === "ack" &&
							Math.abs(f.tMs - 10_000) < 100,
					),
				).toBe(true);
		// One stream is in the fixture whole, for 30 s.
		for (const direction of ["tx", "rx"])
			for (const at of [10_000, 20_000, 30_000])
				expect(
					rowsOf("1 05 closed").some(
						(f) =>
							f.direction === direction &&
							f.type === "ack" &&
							Math.abs(f.tMs - at) < 100,
					),
				).toBe(true);
	});
});

describe("romon frames with secrets", () => {
	interface SecretRecord {
		sender: "agent" | "target";
		key: string;
		frameHex: string;
		answersHeaderHex?: string;
		answersKey?: string;
	}
	const secrets = readFixture<SecretRecord>(
		"fixtures/romon/7.25.3-secrets.jsonl",
	);
	const rows = secrets.records.map((r) => ({
		...r,
		frame: decodeFrame(r.frameHex),
	}));
	/** Where a fixed field of the frame lies, from the schema. */
	const span = (name: string) => {
		const item = physical.structure["frame"]?.seq.find((i) => i.name === name);
		if (item?.offset === undefined) throw new Error(`no field ${name}`);
		const own = physical["value-encodings"][item.encoding ?? ""]?.size;
		const size = own ?? Number(item.size);
		return { encoding: item.encoding ?? "", at: item.offset, size };
	};
	/** A field of a frame whose body is not in the fixture. */
	const headerField = (hex: string, name: string) => {
		const { encoding, at, size } = span(name);
		return decodeValue(
			encoding,
			new Uint8Array(Buffer.from(hex, "hex").subarray(at, at + size)),
		);
	};

	test("every type decodes, with a secret and without", () => {
		expect(rows.length).toBe(38);
		const seen = new Set(rows.map((r) => `${r.frame.type} ${r.frame.hashed}`));
		expect([...seen].sort()).toEqual(
			["1 0", "1 1", "2 0", "2 1", "3 0", "3 1", "4 1", "5 0", "5 1"].sort(),
		);
	});

	test("hashed is 1 exactly when a secret fits, and only then is there a sequence", () => {
		for (const { frame, key } of rows) {
			expect(frame.hashed).toBe(key === "zero" ? 0 : 1);
			expect(frame.sequence > 0n).toBe(frame.hashed === 1);
		}
		for (const { frameHex } of [...discovery.records, ...streams.records]) {
			const { hashed, sequence, digest } = decodeFrame(frameHex);
			expect([hashed, sequence, digest]).toEqual([0, 0n, "00".repeat(16)]);
		}
	});

	test("a sender's sequence rises, also into another type", () => {
		for (const sender of ["agent", "target"]) {
			const all = rows
				.filter((r) => r.sender === sender && r.frame.hashed)
				.map((r) => r.frame.sequence);
			// The target restarted twice, but the low values are not in the fixture.
			const drops = all.filter((s, i) => s <= (all[i - 1] ?? 0n)).length;
			expect(all.length).toBeGreaterThan(5);
			expect(drops).toBe(0);
		}
	});

	test("a sequence-error answers a good digest with a sequence not above the last", () => {
		const errors = rows.filter(
			(r) => r.frame.type === typeNamed("sequence-error"),
		);
		expect(errors.length).toBe(22);
		for (const e of errors) {
			const last = e.frame.body["last-accepted"] as bigint;
			const header = e.answersHeaderHex ?? "";
			const answered = { sequence: headerField(header, "sequence") as bigint };
			expect([e.answersKey, headerField(header, "hashed")]).toEqual([e.key, 1]);
			expect(answered.sequence <= last).toBe(true);
			expect(e.frame.length).toBe(50);
			// It goes to the MAC the answered frame came from.
			expect((e.answersHeaderHex ?? "").slice(12, 24)).toBe(
				e.frame.destination.replaceAll(":", ""),
			);
		}
	});

	test("a hello goes to the multicast address", () => {
		const hellos = rows.filter((r) => r.frame.type === typeNamed("hello"));
		expect(hellos.length).toBe(4);
		for (const { frame } of hellos)
			expect([frame.destination, frame.length]).toEqual([
				profile.transport.multicast,
				58,
			]);
	});

	test("the digest rule of the schema gives a known answer", () => {
		// Made up, not captured. The digest was computed with Python's hmac over
		// the frame with bytes 26 to 41 zero; the field itself holds ff here.
		const { algorithm, over, "zeroed-field": zeroed } = physical.digest;
		const frame = Buffer.from(rows[0]?.frameHex ?? "", "hex");
		const field = span("digest");
		frame.fill(0xff, field.at, field.at + field.size);
		const covered = Buffer.from(frame);
		expect(over).toBe("frame");
		expect(physical.structure[over]?.seq[0]?.offset).toBe(0);
		const { at, size } = span(zeroed);
		covered.fill(0, at, at + size);
		const [kind, hash] = algorithm.split("-");
		expect(kind).toBe("HMAC");
		const digest = (b: Buffer) =>
			createHmac(hash ?? "", "m2ir example")
				.update(b)
				.digest("hex");
		expect(digest(covered)).toBe("a30002449dbb598415966a3a21824e3e");
		expect(digest(frame)).not.toBe("a30002449dbb598415966a3a21824e3e");
	});

	test("a sequence keeps all 64 bits", () => {
		for (const n of [0n, 2n ** 40n, 2n ** 53n + 1n, 2n ** 64n - 1n]) {
			const bytes = Buffer.alloc(8);
			bytes.writeBigUInt64BE(n);
			expect(decodeValue("u64be", new Uint8Array(bytes))).toBe(n);
		}
	});
});

describe("romon consumer check", () => {
	/** What a consumer may say about one record of a frame from `version`. */
	function explain(r: NamedRecord, version: string) {
		const def = r.name ? profile.records[String(r.tag)] : undefined;
		return {
			label: r.name ?? `tag ${r.tag}`,
			value: r.value,
			versionOk: def?.["versions-seen"].includes(version) ?? false,
			evidence: def?.evidence?.map((e) => e.ref) ?? [],
		};
	}
	const reply = agentReplies[0]?.frameHex ?? "";

	test("a captured reply comes out as named fields with evidence", () => {
		const said = namedRecords(decodeFrame(reply).body).map((r) =>
			explain(r, "7.25.3"),
		);
		expect(said.map((s) => s.label)).toEqual([
			"route",
			"route",
			"identity",
			"version",
			"board",
			"uptime",
		]);
		for (const s of said) {
			expect(s.versionOk).toBe(true);
			expect(s.evidence.length).toBeGreaterThan(0);
		}
	});

	test("an unknown tag keeps its number and bytes", () => {
		// The board record 05 03 "CHR" with its tag changed to 7.
		const changed = reply.replace("0503434852", "0703434852");
		expect(changed).not.toBe(reply);
		const records = namedRecords(decodeFrame(changed).body);
		expect(explain(records[4] as NamedRecord, "7.25.3")).toEqual({
			label: "tag 7",
			value: "434852",
			versionOk: false,
			evidence: [],
		});
		expect(records[5]?.name).toBe("uptime");
	});

	test("another version is reported as not covered", () => {
		const [first] = namedRecords(decodeFrame(reply).body);
		expect(explain(first as NamedRecord, "7.16.2").versionOk).toBe(false);
	});

	test("malformed frames and unknown message types are refused", () => {
		expect(() => decodeFrame(reply.slice(0, -2))).toThrow("runs past the end");
		expect(() => decodeFrame(`${reply}00`)).toThrow("runs past the end");
		expect(() =>
			decodeFrame(`${reply.slice(0, 28)}06${reply.slice(30)}`),
		).toThrow("no body for type 6");
		// A data frame that claims no hop, or three.
		const data = streams.records[0]?.frameHex ?? "";
		for (const count of ["00", "03"])
			expect(() =>
				decodeFrame(`${data.slice(0, 108)}${count}${data.slice(110)}`),
			).toThrow("not supported");
		expect(() =>
			decodeFrame(`${reply.slice(0, 32)}0001${reply.slice(36)}`),
		).toThrow("length 1");
	});
});
