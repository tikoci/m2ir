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
	"entry-order": { first: string[]; then: string[] };
	"rows-on-opening": { "one-row-per": string[]; kept: string };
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
		expect(samples.length).toBe(21);
		expect(all.length).toBe(36);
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

	test("entries follow `entry-order`, the second part as listed or reversed", () => {
		const first = profile["entry-order"].first.map(key);
		const listed = profile["entry-order"].then.map(key);
		const session = key("SESSION");
		const seen = new Set<string>();
		for (const record of all) {
			const keys = record.map((e) => e.key);
			expect(keys.slice(0, first.length)).toEqual(first);
			const rest = keys.slice(first.length);
			const direction = rest[0] === listed[0] ? "listed" : "reversed";
			seen.add(direction);
			expect(rest.filter((k) => k !== session)).toEqual(
				direction === "listed" ? listed : listed.toReversed(),
			);
			if (rest.includes(session)) {
				const gap = rest.indexOf(session) - rest.indexOf(key("PASSWORD"));
				expect(Math.abs(gap)).toBe(1);
			}
		}
		expect(seen).toEqual(new Set(["listed", "reversed"]));
	});

	test("KEEP_PASSWORD in every sample", () => {
		const user = "user-with-saved-123-password-profile-own";
		const both = `${user}-with-group-mygroup-with-comment-mycomment-and-admin-nopassword-on-same-ip-address`;
		const romon = "romon-mac-saved-with";
		const expected: Record<string, boolean[]> = {
			"admin-nosaved-password-no-group": [false],
			"admin-nosaved-password-profile-none": [false],
			"admin-with-saved-empty-password-profile-none": [true],
			"admin-with-saved-empty-password-profile-owne": [true],
			"encrypted-min-with-one-normal-one-romon": [true, false],
			"encrypted-saved-by-winbox-4.5-test-one": [
				...[true, true, true, true, true, true],
				...[false, true, true],
			],
			min: [],
			[`${romon}-no-password-enabled-with-winbox-proxy-using-claude-saved`]: [
				true,
				false,
			],
			[`${romon}-winbox-proxy-using-claude-saved-with-password`]: [true, true],
			"saved-by-winbox-4.5-row-ids-above-255": [false, false, false],
			"user-with-no-saved-password-profile-own-with-group-mygroup-with-comment-mycomment":
				[false],
			"user-with-saved-123-password-profile-none": [true],
			[user]: [true],
			[`${user}-with-group-mygroup`]: [true],
			[`${user}-with-group-mygroup-with-comment-mycomment`]: [true],
			// Despite the file name, the user row has no password in these three.
			[`${both}-shows-two-entries`]: [false, false],
			[`${both}-with-saved-password-on-admin-shows-two-entries`]: [false, true],
			[`${both}-with-saved-password-with-comments-with-group-on-admin-shows-two-entries`]:
				[false, true],
			"using-mac-address-no-saved-password-no-group-no-comments": [false],
			"using-mac-address-no-saved-password": [false],
			"using-mac-address-with-saved-password": [true],
		};
		const actual = Object.fromEntries(
			[...byFile].map(([file, rows]) => [
				file.replace(/\.cdb$/, ""),
				rows.map((r) => get(r, "KEEP_PASSWORD")),
			]),
		);
		expect(actual).toEqual(expected);
	});

	test("no record has a PASSWORD with KEEP_PASSWORD false", () => {
		for (const record of all) {
			if (get(record, "PASSWORD") !== "") {
				expect(get(record, "KEEP_PASSWORD")).toBe(true);
			}
		}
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

	test("STD_ID is 32 bits wide above 255, in a file of three rows", () => {
		const rows = byFile.get("saved-by-winbox-4.5-row-ids-above-255.cdb");
		const ids = rows?.map((r) => r.find((e) => e.key === key("STD_ID")));
		expect(ids).toEqual(
			[558, 559, 560].map((value) => ({
				key: key("STD_ID"),
				tcode: 0x08,
				value,
			})),
		);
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

// One list as we wrote it, and as WinBox 4.5 saved it after it had opened it
// and a comment had been changed. Each target in it was then connected to.
describe("a list with RoMON targets in WinBox 4.5", () => {
	const fixture = JSON.parse(
		read("fixtures/winbox-cdb/4.5-romon-list.json"),
	) as {
		written: string;
		saved: string;
		cases: { target: string; port: number | null; login: string | null }[];
	};
	const load = (hex: string) =>
		records({ file: "", "file-password": null, hex });
	const [written, saved] = [load(fixture.written), load(fixture.saved)];
	const same = ["HOST", "LOGIN", "ROMON_AGENT"];
	const values = (r: Entry[], names: string[]) => names.map((n) => get(r, n));

	test("one row is kept for each address and user, the last in the file", () => {
		const { "one-row-per": unique, kept } = profile["rows-on-opening"];
		expect(kept).toBe("last-in-the-file");
		const id = (r: Entry[]) => JSON.stringify(values(r, unique));
		const expected = written.filter(
			(r, i) => !written.slice(i + 1).some((later) => id(later) === id(r)),
		);
		expect([written.length, saved.length]).toEqual([19, 18]);
		expect(saved.map((r) => values(r, same))).toEqual(
			expected.map((r) => values(r, same)),
		);
	});

	test("rows get new ids in the order of the file", () => {
		const ids = saved.map((r) => get(r, "STD_ID") as number);
		expect(ids).toEqual(ids.map((_, i) => (ids[0] as number) + i));
		const before = written.map((r) => get(r, "STD_ID") as number);
		expect(before).not.toEqual(before.toSorted((a, b) => a - b));
	});

	test("the agent's row is the first whose HOST is the text in ROMON_AGENT", () => {
		for (const { target, port, login } of fixture.cases) {
			const row = saved.find((r) => get(r, "NOTE") === target);
			const agent = get(row as Entry[], "ROMON_AGENT");
			const found = saved.find((r) => get(r, "HOST") === agent);
			expect([target, found && get(found, "LOGIN")]).toEqual([
				target,
				login ?? undefined,
			]);
			if (port !== null) expect(agent).toBe(`127.0.0.1:${port}`);
		}
	});

	test("the two rows WinBox had changed are the two in reversed order", () => {
		const last = profile["entry-order"].then.at(-1) as string;
		const reversed = saved.filter(
			(r) => r[profile["entry-order"].first.length]?.key === key(last),
		);
		expect(reversed.map((r) => get(r, "NOTE"))).toEqual([
			"agent of A, H and I, leave- saved",
			"X: second in the file, lower id",
		]);
	});
});
