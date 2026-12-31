// What the RouterOS console prints for a failed command.
//
// Schema under test: error-text in profiles/winbox-ipc/std-errors.yaml and
// messages in console-errors.yaml, against replies of seven CHR versions in
// fixtures/console-errors/rejections.jsonl.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { loadYamlDoc, repoPath } from "./m2-replay";

interface Message {
	text: string;
	errno?: number;
	from?: string;
	to?: string;
	"absent-in"?: string[];
	"seen-live"?: "all" | string[];
}
interface Rejection {
	command: string;
	via: "ssh-exec" | "terminal";
	reply: string;
	/** Lines that are no message: progress, echoed input, a script's text. */
	other?: string[];
	versions: string[];
	exit?: Record<string, number>;
}

const stdErrors = loadYamlDoc<{
	"error-text": { rows: Record<string, { console: string; library: string }> };
	errors: Record<string, unknown>;
}>("profiles/winbox-ipc/std-errors.yaml");
interface Rule {
	text: string;
	errno?: number;
	errstr?: true;
	"errno-class-not"?: { mask: number; value: number };
}
const schema = loadYamlDoc<{
	"reply-to-text": { "default-errno": number; rules: Rule[] };
	"versions-read": { versions: string[]; "tested-live": string[] };
	messages: Record<string, Message[]>;
}>("profiles/winbox-ipc/console-errors.yaml");

const { versions, "tested-live": testedLive } = schema["versions-read"];
const messages = Object.values(schema.messages).flat();
const rejections = readFileSync(
	repoPath("fixtures/console-errors/rejections.jsonl"),
	"utf8",
)
	.trim()
	.split("\n")
	.map((line) => JSON.parse(line) as Rejection);
/** Both tables as read from the program, not from the schema. */
const program = JSON.parse(
	readFileSync(repoPath("fixtures/console-errors/number-texts.json"), "utf8"),
) as Record<"console" | "library", string[]>;
const consoleText = Object.values(stdErrors["error-text"].rows).map(
	(row) => row.console,
);

const pattern = (text: string) =>
	text
		.replace(/[\\^$.*+?()[\]|]/g, "\\$&")
		.replaceAll("{name}", "\\S+")
		.replaceAll("{text}", ".+");
const patterns = messages.map(({ text, errno }) => {
	const number = errno === undefined ? "" : `(?: \\(${errno & 0xffff}\\))?`;
	return new RegExp(`^${pattern(text)}${number}$`);
});
const PARSER =
	/^(?:syntax error|(?:bad|expected|missing) .+) \(line \d+ column \d+\)$/;
const LOCATION = / ?\([/:][^()]*(?:\([^)]*\)[^()]*)?\)$/;

const lines = ({ reply }: Rejection) =>
	reply.split("\n").map((raw) => {
		let line = raw.trim();
		while (LOCATION.test(line)) line = line.replace(LOCATION, "");
		return line;
	});
const matches = (line: string) =>
	patterns.flatMap((regex, i) => (regex.test(line) ? [i] : []));
const range = ({ from, to, "absent-in": absent = [] }: Message) =>
	versions
		.slice(
			from ? versions.indexOf(from) : 0,
			to ? versions.indexOf(to) + 1 : undefined,
		)
		.filter((version) => !absent.includes(version));

/** The lines of a reply that must be messages. */
const diagnostics = (row: Rejection) =>
	lines(row).filter((line) => line && !row.other?.includes(line));

/** Apply reply-to-text to the error fields of a reply. */
function render(errno?: number, errstr = "") {
	const { "default-errno": fallback, rules } = schema["reply-to-text"];
	const value = errno ?? fallback;
	const rule = rules.find((r) => {
		const other = r["errno-class-not"];
		if (r.errno !== undefined) return r.errno === value;
		if (r.errstr) return errstr !== "";
		return !other || (value & other.mask) !== other.value;
	});
	const number = value & 0xffff;
	return rule?.text
		.replace("{errstr}", errstr)
		.replace("{console-text}", consoleText[Math.min(number, 14)] ?? "")
		.replace("{number}", String(number));
}

describe("error numbers", () => {
	test("reply-to-text gives the text of the program", () => {
		expect(render(0xfd0001, "ignored")).toBe("interrupted");
		expect(render(0xfe0006, "already have such address")).toBe(
			"failure: already have such address",
		);
		expect(render(0x020001)).toBe("failure");
		expect(render(0xfe0004)).toBe("no such item (4)");
		expect(render(0x01fe0004)).toBe("no such item (4)");
		expect(render(0xfe0013)).toBe("error (19)");
		expect(render()).toBe("error (1)");
	});

	test("both tables cover 0 to 14, as in the program", () => {
		const rows = Object.values(stdErrors["error-text"].rows);
		expect(consoleText).toEqual(program.console);
		expect(rows.map((row) => row.library)).toEqual(program.library);
		expect(Object.keys(stdErrors["error-text"].rows).map(Number)).toEqual(
			Array.from({ length: 15 }, (_, i) => 0xfe0000 + i),
		);
	});

	test("a message with an errno has that number's text", () => {
		for (const { text, errno } of messages) {
			if (errno === undefined) continue;
			expect(consoleText[errno & 0xffff]).toMatch(
				new RegExp(`^${pattern(text)}$`),
			);
		}
	});

	test("numbers in live replies follow the table", () => {
		const seen = new Set<number>();
		for (const line of rejections.flatMap(lines)) {
			const [, text, number] = line.match(/^(.+) \((\d+)\)$/) ?? [];
			if (!text || text.startsWith("failure:")) continue;
			expect(text).toBe(consoleText[Number(number)] ?? "error");
			seen.add(Number(number));
		}
		expect([...seen].sort((a, b) => a - b)).toEqual([4, 9, 11]);
	});
});

describe("messages", () => {
	test("version ranges name versions that were read", () => {
		for (const message of messages) {
			const { from, to, "absent-in": absent = [] } = message;
			for (const version of [from, to, ...absent]) {
				if (version) expect(versions).toContain(version);
			}
			expect(range(message)).not.toBeEmpty();
		}
	});

	test("every line of a failed command is a message or marked", () => {
		for (const row of rejections) {
			for (const line of diagnostics(row)) {
				if (!PARSER.test(line))
					expect([line, matches(line)]).not.toEqual([line, []]);
			}
			for (const line of row.other ?? []) {
				expect(lines(row)).toContain(line);
				expect([line, matches(line)]).toEqual([line, []]);
			}
		}
	});

	test("only the text of :error is left without a message", () => {
		const silent = rejections.filter((row) => !diagnostics(row).length);
		for (const { command } of silent) expect(command).toContain(":error ");
		expect(silent).not.toBeEmpty();
	});

	test("a message is seen only in versions that have it", () => {
		const seen = messages.map(() => new Set<string>());
		for (const row of rejections) {
			const inner = diagnostics(row).map((line) =>
				line.replace(/^Script Error: /, ""),
			);
			for (const i of [...diagnostics(row), ...inner].flatMap(matches)) {
				for (const version of row.versions) seen[i]?.add(version);
			}
		}
		messages.forEach((message, i) => {
			const live = testedLive.filter((version) => seen[i]?.has(version));
			const listed = message["seen-live"] ?? [];
			expect(live).toEqual(listed === "all" ? testedLive : listed);
			for (const version of live) expect(range(message)).toContain(version);
		});
	});
});

test("versions that returned 0 for a failed command", () => {
	const wrong = (rows: Rejection[]) =>
		testedLive.filter((version) => rows.some((r) => r.exit?.[version] === 0));
	const backup = rejections.filter((r) => r.command.includes("backup"));
	const others = rejections.filter((r) => !r.command.includes("backup"));
	const affected = ["7.20.8", "7.21.5", "7.23.8", "7.24.8", "7.25.3"];
	expect(wrong(others)).toEqual(affected);
	expect(wrong(backup)).toEqual(["6.49.24", ...affected]);
	for (const { exit = {} } of backup) {
		for (const version of ["6.49.24", "7.20.8"]) {
			expect(exit[version] ?? 0).toBe(0);
		}
	}
});
