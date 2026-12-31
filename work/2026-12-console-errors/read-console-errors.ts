/**
 * Read RouterOS's own error texts from a release and compare them with the
 * schema.
 *
 *   bun work/2026-12-console-errors/read-console-errors.ts <version> [base]
 *
 * Prints the two number tables if they differ from std-errors.yaml, the
 * messages whose version range in console-errors.yaml disagrees with the
 * release, and, with a base version, the sentences that only one of the two
 * has. A release that is not in versions-read is compared with its nearest
 * neighbor there, see `expected`. For a template, finding each of its parts
 * somewhere is only a hint. Needs unsquashfs. Downloads go to a
 * temporary folder that is removed; a package listed in packages.sha256 must
 * have that hash.
 */

import { createHash } from "node:crypto";
import { lstatSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";

import { findRepoRoot } from "../../src/tooling/repo-paths.ts";

const ROOT = findRepoRoot();
const DOWNLOAD = "https://download.mikrotik.com/routeros";

type Side = "console" | "library";

export interface Program {
	bytes: Buffer;
	/** Load segments as [virtual address, file offset, size]. */
	segments: [number, number, number][];
}

export function parseElf(bytes: Buffer): Program {
	if (bytes.readUInt32BE(0) !== 0x7f454c46 || bytes[4] !== 1) {
		throw new Error("Expected a 32-bit ELF program; use the x86 package.");
	}
	const start = bytes.readUInt32LE(28);
	const segments: Program["segments"] = [];
	for (let i = 0; i < bytes.readUInt16LE(44); i++) {
		const at = start + 32 * i;
		if (bytes.readUInt32LE(at) !== 1) continue;
		segments.push([
			bytes.readUInt32LE(at + 8),
			bytes.readUInt32LE(at + 4),
			bytes.readUInt32LE(at + 16),
		]);
	}
	return { bytes, segments };
}

function stringAt({ bytes, segments }: Program, address: number) {
	const hit = segments.find(([v, , n]) => address >= v && address < v + n);
	if (!hit) return null;
	const offset = address - hit[0] + hit[1];
	return bytes.toString("latin1", offset, bytes.indexOf(0, offset));
}

/** The strings of the pointer table that holds `anchor` at `index`. */
function readTable(program: Program, anchor: string, index: number) {
	const { bytes, segments } = program;
	const offset = bytes.indexOf(`\0${anchor}\0`, 0, "latin1") + 1;
	const segment = segments.find(([, o, n]) => offset >= o && offset < o + n);
	if (offset === 0 || !segment) throw new Error(`No string "${anchor}".`);
	const pointer = Buffer.alloc(4);
	pointer.writeUInt32LE(offset - segment[1] + segment[0]);
	for (let at = bytes.indexOf(pointer); at >= 0; ) {
		const first = at - 4 * index;
		if (at % 4 === 0 && first >= 0) {
			const row: string[] = [];
			for (let entry = first; entry + 4 <= bytes.length; entry += 4) {
				const text = stringAt(program, bytes.readUInt32LE(entry));
				if (!text || !/^[\x20-\x7e]+$/.test(text)) break;
				row.push(text);
			}
			if (row.length > index) return row;
		}
		at = bytes.indexOf(pointer, at + 1);
	}
	throw new Error(`No table of strings points to "${anchor}".`);
}

async function readRelease(version: string) {
	const v6 = version.startsWith("6.");
	const url = `${DOWNLOAD}/${version}/routeros-${v6 ? "x86-" : ""}${version}.npk`;
	const response = await fetch(url);
	if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
	const npk = Buffer.from(await response.arrayBuffer());
	const hash = createHash("sha256").update(npk).digest("hex");
	const pinned = readFileSync(join(import.meta.dir, "packages.sha256"), "utf8")
		.split("\n")
		.find((line) => line.endsWith(` ${url.split("/").at(-1)}`));
	if (pinned && !pinned.startsWith(hash)) {
		throw new Error(`${url}: not the package in packages.sha256.`);
	}
	const image = npk.indexOf("hsqs");
	if (image < 0) throw new Error(`${url}: no squashfs image inside.`);
	const dir = mkdtempSync(join(tmpdir(), "routeros-"));
	try {
		const path = v6 ? "nova/bin/console" : "nova/bin/parser";
		await Bun.write(join(dir, "image"), npk.subarray(image));
		const run = Bun.spawnSync([
			"unsquashfs",
			...["-q", "-n", "-no-xattrs", "-d", join(dir, "root")],
			...[join(dir, "image"), path, "lib/libumsg.so"],
		]);
		if (!run.success) {
			throw new Error(`unsquashfs: ${run.stderr.toString().trim()}`);
		}
		const read = (file: string) => {
			const target = join(dir, "root", file);
			if (!lstatSync(target).isFile()) throw new Error(`${file}: not a file.`);
			return parseElf(readFileSync(target));
		};
		return { console: read(path), library: read("lib/libumsg.so") };
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

/**
 * Whether the program has a fixed text of its own. The linker stores a text
 * that ends another one, such as `not an array` in `input not an array`, only
 * once. Such a text counts if something points to its start. Only what the
 * program loads counts, not its section names or debug data.
 */
function hasText({ bytes, segments }: Program, text: string) {
	const loaded = (wanted: Buffer) => {
		const found: { at: number; address: number }[] = [];
		for (let at = bytes.indexOf(wanted); at >= 0; ) {
			const end = at + wanted.length;
			const hit = segments.find(([, o, n]) => at >= o && end <= o + n);
			if (hit) found.push({ at, address: at - hit[1] + hit[0] });
			at = bytes.indexOf(wanted, at + 1);
		}
		return found;
	};
	return loaded(Buffer.from(`${text}\0`, "latin1")).some(({ at, address }) => {
		if (bytes[at - 1] === 0) return true;
		const pointer = Buffer.alloc(4);
		pointer.writeUInt32LE(address);
		return loaded(pointer).length > 0;
	});
}

/** Whether the program has a fixed text, or all literal parts of a template. */
export function hasMessage(program: Program, text: string) {
	if (!text.includes("{")) return hasText(program, text);
	return text
		.split(/\{(?:name|text|value)\}/)
		.map((part) => part.replace(/ \($|^\)$/g, "").trimEnd())
		.filter((part) => part.trim().length > 2)
		.every((part) => program.bytes.includes(part, 0, "latin1"));
}

/** NUL-terminated strings with a space, which leaves out symbol names. */
function sentences({ bytes }: Program) {
	const found = bytes.toString("latin1").match(/[\t\x20-\x7e]{6,}(?=\0)/g);
	return new Set((found ?? []).filter((text) => /[a-z]{2} [a-z%]/i.test(text)));
}

export interface Message {
	text: string;
	from?: string;
	to?: string;
	"absent-in"?: string[];
	program?: string;
}

/** `7.26rc4` as numbers in release order: beta, rc, release. */
function parseVersion(version: string) {
	const match = version.match(/^(\d+)\.(\d+)(?:\.(\d+)|(beta|rc)(\d+))?$/);
	if (!match) throw new Error(`"${version}" is not a RouterOS version.`);
	const [, major, minor, patch, stage, build] = match;
	const step = stage ? (stage === "beta" ? -2 : -1) : Number(patch ?? 0);
	return [Number(major), Number(minor), step, Number(build ?? 0)] as const;
}

function compareVersions(a: string, b: string) {
	const [left, right] = [parseVersion(a), parseVersion(b)];
	for (const [i, part] of left.entries()) {
		if (part !== right[i]) return part - (right[i] ?? 0);
	}
	return 0;
}

/**
 * The versions that were read and tell what to expect of `version`: itself,
 * else the nearest older and newer one of its branch (only 7.24.8 for 7.24.9),
 * or of its major version if no release of the branch was read.
 */
export function neighbors(version: string, read: string[]) {
	if (read.includes(version)) return [version];
	const [major, minor] = parseVersion(version);
	const nearest = (names: string[]) => {
		const sorted = names.toSorted(compareVersions);
		const older = sorted.findLast((name) => compareVersions(name, version) < 0);
		const newer = sorted.find((name) => compareVersions(name, version) > 0);
		return [older, newer].filter((name) => name !== undefined);
	};
	const same = read.filter((name) => parseVersion(name)[0] === major);
	const branch = same.filter((name) => parseVersion(name)[1] === minor);
	const found = nearest(branch.length ? branch : same);
	if (!found.length) throw new Error(`No RouterOS ${major} release was read.`);
	return found;
}

/** Whether the schema expects the message; null if the neighbors disagree. */
export function expected(message: Message, version: string, read: string[]) {
	const at = (name: string) => read.indexOf(name);
	const listed = neighbors(version, read).map(
		(name) =>
			(!message.from || at(name) >= at(message.from)) &&
			(!message.to || at(name) <= at(message.to)) &&
			!message["absent-in"]?.includes(name),
	);
	return listed.every((value) => value === listed[0]) ? !!listed[0] : null;
}

function load<T>(file: string) {
	const path = join(ROOT, "profiles/winbox-ipc", file);
	return parse(readFileSync(path, "utf8")) as T;
}

if (import.meta.main) {
	const [version, base] = Bun.argv.slice(2);
	if (!version) throw new Error("Name a RouterOS version, such as 7.24.8.");
	const [release, other] = await Promise.all([
		readRelease(version),
		base ? readRelease(base) : null,
	]);
	const rows = Object.values(
		load<{
			"error-text": { rows: Record<string, Record<Side, string>> };
		}>("std-errors.yaml")["error-text"].rows,
	);
	const tables = {
		console: readTable(release.console, "missing values", 5),
		library: readTable(release.library, "unknown id", 4),
	};
	for (const side of ["console", "library"] as const) {
		const same =
			rows.length === tables[side].length &&
			rows.every((row, i) => row[side] === tables[side][i]);
		console.log(`${side} table: ${same ? "as in std-errors.yaml" : "CHANGED"}`);
		if (!same) console.log(tables[side]);
	}
	const { messages, "versions-read": read } = load<{
		"versions-read": { versions: string[] };
		messages: Record<string, Message[]>;
	}>("console-errors.yaml");
	const near = neighbors(version, read.versions);
	console.log(
		`\nDifferent in ${version} than console-errors.yaml says for ${near.join(" and ")}:`,
	);
	const open: string[] = [];
	for (const message of Object.values(messages).flat()) {
		if (message.program) continue;
		const listed = expected(message, version, read.versions);
		const found = hasMessage(release.console, message.text);
		if (listed === null) {
			open.push(`  ${found ? "present" : "missing"}: ${message.text}`);
			continue;
		}
		// Parts of a template can come from other messages.
		if (found === listed || (found && message.text.includes("{"))) continue;
		console.log(`  ${found ? "present" : "missing"}: ${message.text}`);
	}
	if (open.length) {
		console.log(`\nOnly one of ${near.join(" and ")} has these:`);
		for (const line of open) console.log(line);
	}
	if (other) {
		const [now, before] = [
			sentences(release.console),
			sentences(other.console),
		];
		console.log(`\nOnly in ${version}:`);
		for (const s of now) if (!before.has(s)) console.log(`  ${s}`);
		console.log(`\nOnly in ${base}:`);
		for (const s of before) if (!now.has(s)) console.log(`  ${s}`);
	}
}
