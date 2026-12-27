// WinBox CDB canonical YAML against files WinBox saved.
//
// The parser here follows physical/nv-message.yaml: magic, then TLVs, with
// no header in between. Key names, tcodes and presence come from
// profiles/winbox-cdb/profile.yaml.

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

function read(rel: string): string {
	return readFileSync(
		fileURLToPath(new URL(`../../../${rel}`, import.meta.url)),
		"utf8",
	);
}

interface KeyEntry {
	key: number;
	"canonical-name": string;
	tcodes: number[];
	presence: "always" | "optional";
}
interface Profile {
	container: {
		magics: { name: string; bytes: number[] }[];
		encrypted: { "drop-bytes": number };
	};
	keys: KeyEntry[];
}
interface Sample {
	file: string;
	"file-password": string | null;
	hex: string;
}
interface Entry {
	key: number;
	tcode: number;
	value: string | number | boolean;
}

const profile = parseYaml(read("profiles/winbox-cdb/profile.yaml")) as Profile;
const { samples } = JSON.parse(read("fixtures/winbox-cdb/samples.json")) as {
	samples: Sample[];
};

function magic(name: string): string {
	const found = profile.container.magics.find((m) => m.name === name);
	if (!found) throw new Error(`no ${name} magic in the profile`);
	return Buffer.from(found.bytes).toString("hex");
}

function rc4(key: Buffer, data: Buffer, drop: number): Buffer {
	const s = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
	const at = (i: number) => s[i & 0xff] as number;
	const swap = (i: number, j: number) => {
		const held = at(i);
		s[i] = at(j);
		s[j] = held;
	};
	let j = 0;
	for (let i = 0; i < 256; i++) {
		j = (j + at(i) + (key[i % key.length] as number)) & 0xff;
		swap(i, j);
	}
	let i = 0;
	j = 0;
	const next = () => {
		i = (i + 1) & 0xff;
		j = (j + at(i)) & 0xff;
		swap(i, j);
		return at(at(i) + at(j));
	};
	for (let n = 0; n < drop; n++) next();
	return Buffer.from(data.map((byte) => byte ^ next()));
}

function decrypt(file: Buffer, password: string): Buffer {
	const key = createHash("sha1")
		.update(file.subarray(4, 36))
		.update(password)
		.digest();
	return rc4(key, file.subarray(36), profile.container.encrypted["drop-bytes"]);
}

function parseMessage(message: Buffer): Entry[] {
	expect(message.toString("latin1", 0, 2)).toBe("M2");
	const entries: Entry[] = [];
	let at = 2;
	while (at < message.length) {
		const key = message.readUIntLE(at, 3);
		const tcode = message.readUInt8(at + 3);
		at += 4;
		let value: Entry["value"];
		if (tcode === 0x00 || tcode === 0x01) {
			value = tcode === 0x01;
		} else if (tcode === 0x08) {
			value = message.readUInt32LE(at);
			at += 4;
		} else if (tcode === 0x09) {
			value = message.readUInt8(at);
			at += 1;
		} else if (tcode === 0x20 || tcode === 0x21) {
			const width = tcode === 0x20 ? 2 : 1;
			const length = message.readUIntLE(at, width);
			at += width;
			value = message.toString("utf8", at, at + length);
			at += length;
		} else {
			throw new Error(`unexpected tcode 0x${tcode.toString(16)}`);
		}
		entries.push({ key, tcode, value });
	}
	expect(at).toBe(message.length);
	return entries;
}

function records(sample: Sample): Entry[][] {
	let file: Buffer = Buffer.from(sample.hex, "hex");
	if (sample["file-password"] !== null) {
		expect(file.toString("hex", 0, 4)).toBe(magic("encrypted"));
		file = decrypt(file, sample["file-password"]);
	}
	expect(file.toString("hex", 0, 4)).toBe(magic("open"));
	const out: Entry[][] = [];
	let at = 4;
	while (at < file.length) {
		const length = file.readUInt32LE(at);
		out.push(parseMessage(file.subarray(at + 4, at + 4 + length)));
		at += 4 + length;
	}
	expect(at).toBe(file.length);
	return out;
}

function key(name: string): number {
	const found = profile.keys.find((k) => k["canonical-name"] === name);
	if (!found) throw new Error(`no ${name} key in the profile`);
	return found.key;
}
function get(record: Entry[], name: string): Entry["value"] | undefined {
	return record.find((entry) => entry.key === key(name))?.value;
}

const byFile = new Map(samples.map((s) => [s.file, records(s)]));
const all = [...byFile.values()].flat();

describe("winbox-cdb profile", () => {
	test("every record parses, and every entry is a documented key and tcode", () => {
		expect(samples.length).toBe(20);
		expect(all.length).toBe(33);
		for (const entry of all.flat()) {
			const known = profile.keys.find((k) => k.key === entry.key);
			expect(known?.tcodes).toContain(entry.tcode);
		}
	});

	test("keys marked `always` are in every record, once", () => {
		for (const { key: wanted, presence } of profile.keys) {
			const counts = all.map((r) => r.filter((e) => e.key === wanted).length);
			expect(Math.max(...counts)).toBe(1);
			expect(Math.min(...counts)).toBe(presence === "always" ? 1 : 0);
		}
	});

	test("KEEP_PASSWORD is the first entry, then STD_ID", () => {
		for (const record of all) {
			expect(record.slice(0, 2).map((e) => e.key)).toEqual([
				key("KEEP_PASSWORD"),
				key("STD_ID"),
			]);
		}
	});

	test("KEEP_PASSWORD matches the sample's saved-password state", () => {
		const keep = (file: string) =>
			byFile.get(file)?.map((r) => get(r, "KEEP_PASSWORD"));
		expect(keep("admin-nosaved-password-profile-none.cdb")).toEqual([false]);
		expect(keep("admin-with-saved-empty-password-profile-none.cdb")).toEqual([
			true,
		]);
	});

	test("STD_ID does not identify a kind of entry", () => {
		const admin = all.filter(
			(r) => get(r, "HOST") === "192.0.2.1" && get(r, "LOGIN") === "admin",
		);
		expect(new Set(admin.map((r) => get(r, "STD_ID")))).toEqual(
			new Set([5, 7]),
		);
		const seven = all.filter((r) => get(r, "STD_ID") === 7);
		expect(new Set(seven.map((r) => get(r, "ROMON_AGENT") !== ""))).toEqual(
			new Set([true, false]),
		);
	});

	test("STD_ID is dense after the WinBox 4.5 save, but not in general", () => {
		const ids = (file: string) =>
			byFile.get(file)?.map((r) => get(r, "STD_ID"));
		expect(ids("encrypted-saved-by-winbox-4.5-test-one.cdb")).toEqual([
			1, 2, 3, 4, 5, 6, 7, 8, 9,
		]);
		expect(ids("user-with-saved-123-password-profile-none.cdb")).toEqual([6]);
	});

	test("STD_DESCR repeats NOTE", () => {
		for (const record of all) {
			expect(get(record, "STD_DESCR")).toBe(get(record, "NOTE") as string);
		}
	});

	test("a wrong file password does not give the open magic", () => {
		const sample = samples.find((s) => s["file-password"] !== null);
		if (!sample) throw new Error("no encrypted sample");
		const plain = decrypt(Buffer.from(sample.hex, "hex"), "wrong");
		expect(plain.toString("hex", 0, 4)).not.toBe(magic("open"));
	});
});
