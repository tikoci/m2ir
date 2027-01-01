// cspell:ignore pcaps nics
// cspell:ignore axo netdev
/**
 * What the parts of r4.ts share: the three routers, what each link carried
 * since a checkpoint with names in place of addresses, RoMON port settings
 * that are undone, and frames of our own into any NIC.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { readAuth } from "../../harness/auth.ts";
import { toFrameRecord } from "../../harness/decode-pcap.ts";
import { MIDDLE } from "../../harness/lab.ts";
import { labSecret } from "../../harness/lab-secrets.ts";
import {
	agent,
	change,
	type Json,
	type Machine,
	machine,
	onRestore,
	type Row,
	spent,
	target,
	waitFor,
	write,
} from "../../harness/leg.ts";
import { decodeOverlay, isRomon } from "../../harness/overlay.ts";
import { framesFrom, type PcapFrame, pcapEnd } from "../../harness/pcap.ts";

export { agent, target };
export const middle = machine(MIDDLE);
export const routers = { agent, middle, target };
export const SECRETS = {
	S1: labSecret("romon-s1"),
	S2: labSecret("romon-s2"),
};
export const ROMON = "/tool/romon/set";
const PORTS = "/tool/romon/port";
/** Set by every part, so that no id is also an interface MAC. */
export const IDS = {
	agent: "02:AA:00:00:00:01",
	middle: "02:BB:00:00:00:02",
	target: "02:CC:00:00:00:03",
};
const NO_ID = "00:00:00:00:00:00";

/** One captured end of each link; the other end is there to find lost frames. */
export const LINKS = {
	l1: [agent, "ether2", middle, "ether2"],
	l2: [target, "ether2", middle, "ether3"],
	l3: [agent, "ether3", target, "ether3"],
} as const;
export type Link = keyof typeof LINKS;

// ── names ───────────────────────────────────────────────────────────────
const NAMES = new Map<string, string>([
	["01:80:c2:00:88:bf", "multicast"],
	["ff:ff:ff:ff:ff:ff", "all"],
	[NO_ID, "zero"],
]);
for (const [name, m] of Object.entries(routers))
	for (const [nic, mac] of Object.entries(m.nics))
		NAMES.set(mac, `${name}.${nic}`);
for (const [name, id] of Object.entries(IDS)) NAMES.set(id.toLowerCase(), name);
export const nameOf = (mac: string) => NAMES.get(mac.toLowerCase()) ?? mac;
const macAt = (b: Uint8Array, at: number) =>
	Buffer.from(b.subarray(at, at + 6)).toString("hex").match(/../g)?.join(":") ??
	"";
export const macBytes = (s: string) => Buffer.from(s.replaceAll(":", ""), "hex");

// ── captures ────────────────────────────────────────────────────────────
export type Mark = Record<Link, [number, number]>;
const files = (link: Link): [string, string] => {
	const [a, an, b, bn] = LINKS[link];
	return [a.pcaps[an] ?? "", b.pcaps[bn] ?? ""];
};
export function mark(): Mark {
	const of = (link: Link) =>
		files(link).map((f) => pcapEnd(readFileSync(f))) as [number, number];
	return { l1: of("l1"), l2: of("l2"), l3: of("l3") };
}
/** RoMON frames on one link since then, at its first or its second end. */
export const framesOn = (link: Link, since: Mark, end: 0 | 1 = 0): PcapFrame[] =>
	framesFrom(readFileSync(files(link)[end]), since[link][end]).filter((f) =>
		isRomon(f.bytes),
	);
export const typeOf = (f: PcapFrame) => f.bytes[14] ?? 0;
export const sender = (f: PcapFrame) => nameOf(macAt(f.bytes, 6));

/** A frame with names for addresses. Only offsets decide, no field names. */
export function describe(f: PcapFrame): Json {
	const b = Buffer.from(f.bytes);
	const type = typeOf(f);
	const auth = readAuth(f.bytes, SECRETS);
	const head: Json = {
		type,
		from: sender(f),
		to: nameOf(macAt(b, 0)),
		...(auth.hashed
			? { secret: auth.key, sequence: Number(auth.sequence) }
			: {}),
	};
	if (type > 3) return { ...head, bytes: b.length };
	const count = b[54] ?? 0;
	const start = type === 3 ? 60 : 62;
	const hops = Array.from({ length: count }, (_, i) => {
		const at = start + 10 * i;
		return [b.readUInt32BE(at), nameOf(macAt(b, at + 4))];
	});
	const body: Json = {
		...head,
		"id at 42": nameOf(macAt(b, 42)),
		"id at 48": nameOf(macAt(b, 48)),
		hops,
		"byte 55": b[55],
	};
	const end = start + 10 * count;
	if (type === 3) {
		const word = b.readUInt16BE(58);
		// Where the next multiple of 4 after the hops is, counted from 42.
		const at = 42 + ((18 + 10 * count + 3) & ~3);
		return {
			...body,
			bytes: b.length,
			datagram: b.readUInt16BE(56),
			offset: word & 0xfff8,
			flags: word & 7,
			padding: b.subarray(end, at).toString("hex"),
			...((word & 0xfff8) === 0
				? { ports: [b.readUInt16BE(at), b.readUInt16BE(at + 2)] }
				: {}),
		};
	}
	const records: unknown[] = [];
	for (let at = end; at < b.length; ) {
		const [tag, length] = [b[at] ?? 0, b[at + 1] ?? 0];
		const v = b.subarray(at + 2, at + 2 + length);
		at += 2 + length;
		const side = (o: number) => [
			v.readUInt32BE(o),
			v.readUInt16BE(o + 4),
			v.readUInt16BE(o + 6),
			nameOf(macAt(v, o + 8)),
		];
		records.push(
			tag === 1
				? { route: nameOf(macAt(v, 0)), a: side(6), b: side(20) }
				: tag === 3
					? { identity: v.toString() }
					: length === 6
						? { tag, id: nameOf(macAt(v, 0)) }
						: { tag, length },
		);
	}
	return {
		...body,
		"byte 56": b[56],
		"bytes 57 to 61": b.subarray(57, 62).toString("hex"),
		records,
	};
}
/** What goes to the step file: the whole frame, with a digest blanked. */
export const record = (case_: string, link: Link, f: PcapFrame, t0: number) =>
	JSON.stringify({
		case: case_,
		link,
		...toFrameRecord(f, {
			nic: LINKS[link][0].nics[LINKS[link][1]] ?? "",
			capturePoint: `${LINKS[link][0].name}/${LINKS[link][1]}`,
			t0,
		}),
	});
/** Frames that the frozen decoder refuses or leaves bytes of. */
export const undecoded = (frames: PcapFrame[]) =>
	frames.filter((f) => {
		const d = decodeOverlay(f.bytes);
		return !d.ok || d.fields.some((x) => x.name === "unparsed");
	}).length;

// ── each end's way ──────────────────────────────────────────────────────
const SEGMENTS = ["connect", "accept", "data", "ack", "close", "reset"];
/** A stream segment on port 4, in words; null for any other frame. */
export function segment(f: PcapFrame): { port: number; what: string } | null {
	if (typeOf(f) !== 3) return null;
	const b = Buffer.from(f.bytes);
	// A later piece of a datagram has no ports.
	if ((b.readUInt16BE(58) & 0xfff8) !== 0) return null;
	const at = 42 + ((18 + 10 * (b[54] ?? 0) + 3) & ~3);
	const ports = [b.readUInt16BE(at), b.readUInt16BE(at + 2)];
	if (!ports.includes(4)) return null;
	const port = ports.find((p) => p !== 4) ?? 0;
	if (b.length < at + 14) return { port, what: "no segment" };
	const kind = SEGMENTS[b[at + 4] ?? 0];
	const bytes = b.length - at - 14;
	return { port, what: bytes > 0 ? `${kind}, ${bytes} bytes` : `${kind}` };
}
/**
 * What the agent and the target sent since then, each on its own clock from
 * the first frame after `since`: requests for the ways, and stream segments,
 * by link. Same ones in a row are one line with their number.
 */
export function sides(since: Mark): Record<"agent" | "target", string[]> {
	const near: Array<[Link, 0 | 1]> = [["l1", 0], ["l3", 0]];
	const far: Array<[Link, 0 | 1]> = [["l2", 0], ["l3", 1]];
	const of = (own: string, ends: Array<[Link, 0 | 1]>) => {
		const rows = ends
			.flatMap(([l, end]) => framesOn(l, since, end).map((f) => ({ l, f })))
			.sort((a, b) => a.f.t - b.f.t);
		const t0 = rows[0]?.f.t ?? 0;
		const runs: Array<{ key: string; first: number; last: number; n: number }> = [];
		for (const { l, f } of rows) {
			if (!sender(f).startsWith(own)) continue;
			const asks = typeOf(f) === 1 && nameOf(macAt(f.bytes, 42)) === own;
			const s = segment(f);
			if (!asks && !s) continue;
			const key = asks ? "asks for the ways" : `${l} stream ${s?.port}: ${s?.what}`;
			const t = f.t - t0;
			const same = runs.findLast((r) => r.key === key);
			if (same && t - same.last < 1.2) {
				same.last = t;
				same.n++;
			} else runs.push({ key, first: t, last: t, n: 1 });
		}
		return runs.map(
			(r) =>
				`${r.first.toFixed(2)}${r.n > 1 ? ` to ${r.last.toFixed(2)}` : ""} s, ${r.key}${r.n > 1 ? `, ${r.n} times` : ""}`,
		);
	};
	return { agent: of("agent", near), target: of("target", far) };
}

// ── settings ────────────────────────────────────────────────────────────
export const romonOf = async (m: Machine) =>
	(await m.rest.rest("GET", "/tool/romon")) as Row;
export async function useIds(): Promise<void> {
	for (const [name, m] of Object.entries(routers))
		await change(
			m,
			ROMON,
			{ id: IDS[name as keyof typeof IDS] },
			{ id: NO_ID },
		);
}
/** The RoMON port rows of ours, by router and interface. */
const rows = new Map<string, string>();
/** Add or change a port row. Each added one has a step of its own in restore(). */
export async function setPort(
	m: Machine,
	nic: string,
	body: Json,
): Promise<void> {
	const key = `${m.name} ${nic}`;
	const id = rows.get(key);
	if (id) return write(m, "POST", `${PORTS}/set`, { numbers: id, ...body });
	const known = new Set((await m.rows(PORTS)).map((r) => r[".id"]));
	onRestore(async () => {
		// By interface, so a row whose reply was lost is found too.
		for (const r of await m.rows(PORTS))
			if (r["interface"] === nic && !known.has(r[".id"]))
				await write(m, "DELETE", `${PORTS}/${r[".id"]}`);
		rows.delete(key);
	});
	const reply = (await m.rest.rest("PUT", PORTS, {
		interface: nic,
		...body,
	})) as Row;
	spent.writes++;
	rows.set(key, reply[".id"] ?? "");
}
export const link = (m: Machine, nic: string, up: boolean) =>
	write(m, "POST", "/interface/set", {
		numbers: nic,
		disabled: up ? "no" : "yes",
	});

// ── asking ──────────────────────────────────────────────────────────────
export async function ping(args: Json = {}): Promise<number> {
	const answer = (await agent.rest.rest("POST", "/tool/romon/ping", {
		id: IDS.target,
		count: "1",
		...args,
	})) as Row[];
	return Number(answer.at(-1)?.["received"] ?? 0);
}
export async function reachable(maxMs = 15_000): Promise<number> {
	const t0 = performance.now();
	if (!(await waitFor(async () => (await ping()) > 0, maxMs, 100)))
		throw new Error("r4: the target does not answer");
	return Math.round(performance.now() - t0);
}
/** The last round of a discover, one row per router. */
export async function discover(m: Machine, seconds = 2): Promise<Json[]> {
	const all = (await m.rest.rest("POST", "/tool/romon/discover", {
		duration: `${seconds}s`,
	})) as Row[];
	const last = new Map<string, Json>();
	for (const r of all)
		last.set(r["address"] ?? "", {
			address: nameOf(r["address"] ?? ""),
			cost: r["cost"],
			hops: r["hops"],
			path: r["path"]?.split(",").map(nameOf),
			l2mtu: r["l2mtu"],
			identity: r["identity"],
		});
	return [...last.values()];
}

// ── frames of our own ───────────────────────────────────────────────────
/** The socket a NIC listens on, from the router's QEMU command line. */
function socketOf(m: Machine, nic: string): string {
	const ps = Bun.spawnSync(["ps", "-axo", "command"]).stdout.toString();
	const line = ps.split("\n").find((l) => l.includes(`file=${m.pcaps[nic]}`));
	const dump = line
		?.split(/\s+/)
		.find((a) => a.includes(`file=${m.pcaps[nic]}`));
	const netdev = dump?.match(/netdev=([^,\s]+)/)?.[1];
	const own = line
		?.split(/\s+/)
		.find((a) => a.split(",").includes(`id=${netdev}`) && a.includes("local.path="));
	const path = own?.match(/local\.path=([^,\s]+)/)?.[1];
	if (!path) throw new Error(`r4: no socket for ${m.name} ${nic}`);
	return path;
}
export function send(m: Machine, nic: string, frames: Buffer[]): void {
	const r = Bun.spawnSync(
		[
			"python3",
			"-I",
			join(import.meta.dir, "../../harness/inject.py"),
			socketOf(m, nic),
		],
		{ stdin: Buffer.from(frames.map((f) => f.toString("hex")).join("\n")) },
	);
	if (!r.success) throw new Error(`r4: inject: ${r.stderr.toString()}`);
}
