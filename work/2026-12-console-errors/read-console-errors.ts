/**
 * Read RouterOS's own error texts from a release and compare them with the
 * schema.
 *
 *   bun work/2026-12-console-errors/read-console-errors.ts <version> [base]
 *
 * Prints the two number tables if they differ from std-errors.yaml, the
 * messages of console-errors.yaml without a `to` that the release lacks,
 * and, with a base version, the sentences that only one of the two has. Needs
 * unsquashfs. Downloads go to a temporary folder that is removed.
 */

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";

import { findRepoRoot } from "../../src/tooling/repo-paths.ts";

const ROOT = findRepoRoot();
const DOWNLOAD = "https://download.mikrotik.com/routeros";

type Side = "console" | "library";

interface Program {
	bytes: Buffer;
	/** Load segments as [virtual address, file offset, size]. */
	segments: [number, number, number][];
}

function parseElf(bytes: Buffer): Program {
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

/** The 15 strings of the pointer table that holds `anchor` at `index`. */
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
			const row = Array.from({ length: 15 }, (_, i) =>
				stringAt(program, bytes.readUInt32LE(first + 4 * i)),
			);
			if (row.every((text) => text !== null)) return row;
		}
		at = bytes.indexOf(pointer, at + 1);
	}
	throw new Error(`No table of 15 strings points to "${anchor}".`);
}

async function readRelease(version: string) {
	const v6 = version.startsWith("6.");
	const url = `${DOWNLOAD}/${version}/routeros-${v6 ? "x86-" : ""}${version}.npk`;
	const response = await fetch(url);
	if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
	const npk = Buffer.from(await response.arrayBuffer());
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
		const read = (file: string) =>
			parseElf(readFileSync(join(dir, "root", file)));
		try {
			return { console: read(path), library: read("lib/libumsg.so") };
		} catch (cause) {
			throw new Error(`unsquashfs: ${run.stderr.toString().trim()}`, { cause });
		}
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

/** Whether every literal part of a message template is in the program. */
function hasMessage({ bytes }: Program, text: string) {
	return text
		.split(/\{(?:name|text)\}/)
		.map((part) => part.replace(/ \($|^\)$/g, "").trimEnd())
		.filter((part) => part.trim().length > 2)
		.every((part) => bytes.includes(part, 0, "latin1"));
}

/** NUL-terminated strings with a space, which leaves out symbol names. */
function sentences({ bytes }: Program) {
	const found = bytes.toString("latin1").match(/[\t\x20-\x7e]{6,}(?=\0)/g);
	return new Set((found ?? []).filter((text) => /[a-z]{2} [a-z%]/i.test(text)));
}

interface Message {
	text: string;
	to?: string;
	program?: string;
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
		const same = rows.every((row, i) => row[side] === tables[side][i]);
		console.log(`${side} table: ${same ? "as in std-errors.yaml" : "CHANGED"}`);
		if (!same) console.log(tables[side]);
	}
	const messages = Object.values(
		load<{ messages: Record<string, Message[]> }>("console-errors.yaml")
			.messages,
	).flat();
	console.log(`\nIn the schema up to the last release, but not in ${version}:`);
	for (const { text, to, program } of messages) {
		if (to || program || hasMessage(release.console, text)) continue;
		console.log(`  ${text}`);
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
