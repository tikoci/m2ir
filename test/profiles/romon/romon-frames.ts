// cspell:ignore srtt resends
// Schema-driven RoMON frame decoder for the tests.
//
// It knows how to walk physical/romon.yaml and nothing about RoMON itself:
// every offset, size, structure choice and field name comes from that file,
// every meaning from profiles/romon/profile.yaml. It imports nothing from the
// work/ harness, whose decoder produced the evidence.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

export function repoPath(rel: string): string {
	return fileURLToPath(new URL(`../../../${rel}`, import.meta.url));
}
function readYaml<T>(rel: string): T {
	return parseYaml(readFileSync(repoPath(rel), "utf8")) as T;
}

export interface SeqItem {
	name: string;
	offset?: number;
	encoding?: string;
	size?: number | string;
	value?: number;
	supported?: number[];
	unexplained?: boolean;
	kind?: string;
	repeat?: string;
	"present-when"?: { field: string; mask: number; equals: number };
	"switch-on"?: string;
	cases?: Record<string, string>;
}
export interface Scoped {
	confidence: string;
	"versions-seen": string[];
	evidence?: { source: string; ref: string; url?: string }[];
}
export interface MessageType extends Scoped {
	name: string;
	body: string;
	"first-id": string | null;
	"second-id": string | null;
}
export interface RecordType extends Scoped {
	name: string;
	struct?: string;
	encoding?: string;
	length: number | "any";
	repeat: boolean;
	"discover-field"?: string;
	fields?: Record<string, string>;
}
export interface Layout {
	type: number;
	"hop-count": number;
	destination: "multicast" | "unicast";
	tags: number[];
	route: string[];
}

export const physical = readYaml<{
	transport: { ethertype: number };
	scope: { "versions-observed": string[] };
	piece: Scoped & {
		bits: { "is-piece": number; last: number; offset: number };
	};
	digest: { algorithm: string; over: string; "zeroed-field": string };
	structure: Record<string, { size?: number; seq: SeqItem[] }>;
	"value-encodings": Record<string, { size: number | null; endian?: string }>;
}>("physical/romon.yaml");

export const profile = readYaml<{
	scope: { "versions-observed": string[] };
	transport: { ethertype: number; multicast: string };
	"message-types": Record<string, MessageType>;
	records: Record<string, RecordType>;
	"records-not-seen": { tags: number[] };
	layouts: Scoped & { rows: Layout[] };
	datagrams: Scoped & {
		sent: { hops: number; "whole-up-to": number; "piece-bytes": number }[];
		receive: {
			limits: {
				pieces: number;
				unfinished: number;
				"piece-multiple-of": number;
			};
		};
	};
	ports: Record<string, Scoped & { name: string; payload: string }>;
	"segment-types": Record<string, Scoped & { name: string; data?: string }>;
	authentication: Scoped & {
		rules: Record<string, string>;
		"hello-timeout-ms": number;
	};
	stream: Scoped & {
		"lost-peer": {
			"silence-ms": number;
			"looked-at-every-ms": number;
			"unacknowledged-data": { port: number; "gave-up-after-ms": number }[];
		};
		"port-gone": { "source-port-offset": number; payload: string };
		"ack-ranges": { max: number };
		"setup-and-close": { sends: number; "every-ms": number };
		resend: {
			sends: number;
			"srtt-at-first-ms": number;
			"wait-after-send-n": string;
			"srtt-update": string;
		};
		limits: {
			"send-while-in-flight-below": number;
			"receive-ahead": number;
		};
		"segment-size": {
			"path-mtu-less": Record<string, number>;
			"never-below": number;
		};
	};
}>("profiles/romon/profile.yaml");

export function readFixture<T>(rel: string): {
	provenance: { routeros_version: string };
	records: T[];
} {
	const [head, ...rows] = readFileSync(repoPath(rel), "utf8")
		.trimEnd()
		.split("\n")
		.map((l) => JSON.parse(l));
	return { ...head, records: rows };
}

export type Value = number | bigint | string | Struct | Struct[];
export interface Struct {
	[name: string]: Value;
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function decodeValue(encoding: string, bytes: Uint8Array): Value {
	const def = physical["value-encodings"][encoding];
	if (!def) throw new Error(`unknown encoding ${encoding}`);
	const { size, endian } = def;
	if (size !== null && size !== bytes.length)
		throw new Error(`${encoding} takes ${size} B, got ${bytes.length}`);
	if (encoding === "mac48")
		return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join(":");
	if (encoding === "text") return new TextDecoder().decode(bytes);
	if (encoding === "bytes") return hex(bytes);
	if (bytes.length > 1 && endian !== "be" && endian !== "le")
		throw new Error(`${encoding} has no byte order`);
	const ordered = endian === "le" ? bytes.toReversed() : bytes;
	// More than 6 bytes do not fit a number exactly.
	if (bytes.length > 6) return BigInt(`0x${hex(ordered)}`);
	return ordered.reduce((n, b) => n * 256 + b, 0);
}

/** Walk one structure; `at` is where it starts in the frame. */
export function decodeStruct(
	name: string,
	bytes: Uint8Array,
	at = 0,
): { value: Struct; end: number } {
	const def = physical.structure[name];
	if (!def) throw new Error(`no structure ${name}`);
	const out: Struct = {};
	let pos = at;
	const numberAt = (field: string) => {
		const v = out[field];
		if (typeof v !== "number") throw new Error(`${name}.${field}: no number`);
		return v;
	};
	for (const item of def.seq) {
		const when = item["present-when"];
		if (when && (numberAt(when.field) & when.mask) !== when.equals) continue;
		if (item.offset !== undefined && item.offset !== pos)
			throw new Error(`${name}.${item.name} is at ${pos}, not ${item.offset}`);
		if (item["switch-on"]) {
			const key = numberAt(item["switch-on"]);
			const body = item.cases?.[String(key)];
			if (!body) throw new Error(`no body for ${item["switch-on"]} ${key}`);
			const part = decodeStruct(body, bytes, pos);
			out[item.name] = part.value;
			pos = part.end;
		} else if (item.kind) {
			const rows: Struct[] = [];
			const more =
				item.repeat === "eos"
					? () => pos < bytes.length
					: () => rows.length < numberAt(item.repeat ?? "");
			while (more()) {
				const row = decodeStruct(item.kind, bytes, pos);
				rows.push(row.value);
				pos = row.end;
			}
			out[item.name] = rows;
		} else {
			const encoding = item.encoding ?? "";
			const own = physical["value-encodings"][encoding]?.size;
			const size =
				own ??
				(item.size === "eos"
					? bytes.length - pos
					: typeof item.size === "string"
						? numberAt(item.size)
						: item.size);
			if (size === undefined) throw new Error(`${name}.${item.name}: no size`);
			if (pos + size > bytes.length)
				throw new Error(`${name}.${item.name} runs past the end`);
			out[item.name] = decodeValue(encoding, bytes.subarray(pos, pos + size));
			pos += size;
			if (item.value !== undefined && out[item.name] !== item.value)
				throw new Error(`${name}.${item.name} is not ${item.value}`);
			if (item.supported && !item.supported.includes(numberAt(item.name)))
				throw new Error(`${name}.${item.name} ${out[item.name]} not supported`);
		}
	}
	if (def.size !== undefined && pos - at !== def.size)
		throw new Error(`${name} took ${pos - at} B, not ${def.size}`);
	return { value: out, end: pos };
}

/** A structure that must use up all of `bytes`. */
export function decodeWhole(name: string, bytes: Uint8Array): Struct {
	const { value, end } = decodeStruct(name, bytes);
	if (end !== bytes.length)
		throw new Error(`${name} ends at ${end} of ${bytes.length}`);
	return value;
}

export interface Frame {
	destination: string;
	source: string;
	type: number;
	hashed: number;
	length: number;
	sequence: bigint;
	digest: string;
	body: Struct;
}

/** One whole Ethernet frame. Throws when it does not follow the grammar. */
export function decodeFrame(frameHex: string): Frame {
	const bytes = new Uint8Array(Buffer.from(frameHex, "hex"));
	const { value, end } = decodeStruct("frame", bytes);
	const frame = value as unknown as Frame;
	if (frame.length !== bytes.length || end !== bytes.length)
		throw new Error(
			`length ${frame.length}, frame ${bytes.length}, end ${end}`,
		);
	return frame;
}

/** What routers cut a datagram to, by the number of hops. */
export function sentOver(hops: number) {
	const row = profile.datagrams.sent.find((s) => s.hops === hops);
	if (!row) throw new Error(`no sizes for ${hops} hops`);
	return { whole: row["whole-up-to"], cut: row["piece-bytes"] };
}

export interface NamedRecord {
	tag: number;
	/** null when the profile does not know the tag. */
	name: string | null;
	value: Value;
}

/** Name and decode the records of a discovery body with the profile. */
export function namedRecords(body: Struct): NamedRecord[] {
	const seen = new Set<number>();
	return (body["records"] as Struct[]).map((r) => {
		const tag = r["tag"] as number;
		const raw = r["value"] as string;
		const def = profile.records[String(tag)];
		if (!def) return { tag, name: null, value: raw };
		if (seen.has(tag) && !def.repeat) throw new Error(`${def.name}: repeated`);
		seen.add(tag);
		const bytes = new Uint8Array(Buffer.from(raw, "hex"));
		if (def.length !== "any" && def.length !== bytes.length)
			throw new Error(`${def.name}: length ${bytes.length}`);
		return {
			tag,
			name: def.name,
			value: def.struct
				? decodeWhole(def.struct, bytes)
				: decodeValue(def.encoding ?? "bytes", bytes),
		};
	});
}
