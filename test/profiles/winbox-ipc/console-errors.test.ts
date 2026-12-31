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
	versions: string[];
	exit?: Record<string, number>;
}

const stdErrors = loadYamlDoc<{
	"error-text": { rows: Record<string, { console: string; library: string }> };
	errors: Record<string, unknown>;
}>("profiles/winbox-ipc/std-errors.yaml");
const schema = loadYamlDoc<{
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
const consoleText = Object.values(stdErrors["error-text"].rows).map(
	(row) => row.console,
);

const pattern = (text: string) =>
	text
		.replace(/[\\^$.*+?()[\]|]/g, "\\$&")
		.replaceAll("{name}", "\\S+")
		.replaceAll("{text}", ".+");
const patterns = messages.map(
	({ text }) => new RegExp(`^${pattern(text)}(?: \\(\\d+\\))?$`),
);
const PARSER =
	/^(?:syntax error|(?:bad|expected|missing) .+) \(line \d+ column \d+\)$/;
const LOCATION = / ?\((?:\/|:)[^\s;]*(?: \([^)]*\))?; line \d+\)$/;

const lines = ({ reply }: Rejection) =>
	reply
		.replace(LOCATION, "")
		.split("\n")
		.map((line) => line.trim());
const matches = (line: string) =>
	patterns.flatMap((regex, i) => (regex.test(line) ? [i] : []));
const range = ({ from, to, "absent-in": absent = [] }: Message) =>
	versions
		.slice(
			from ? versions.indexOf(from) : 0,
			to ? versions.indexOf(to) + 1 : undefined,
		)
		.filter((version) => !absent.includes(version));

describe("error numbers", () => {
	test("both tables cover 0 to 14", () => {
		expect(consoleText).toHaveLength(15);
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

	test("every failed command but :error text is a known message", () => {
		const unknown = rejections.filter(
			(row) => !lines(row).some((l) => PARSER.test(l) || matches(l).length),
		);
		for (const { command } of unknown) expect(command).toContain(":error ");
		expect(unknown).not.toBeEmpty();
	});

	test("a message is seen only in versions that have it", () => {
		const seen = messages.map(() => new Set<string>());
		for (const row of rejections) {
			for (const i of lines(row).flatMap(matches)) {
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

test("only 7.20.8 to 7.25.3 returned 0 for a failed command", () => {
	const wrong = new Set(
		rejections.flatMap(({ exit = {} }) =>
			Object.keys(exit).filter((version) => exit[version] === 0),
		),
	);
	expect([...wrong].sort()).toEqual([
		"7.20.8",
		"7.21.5",
		"7.23.8",
		"7.24.8",
		"7.25.3",
	]);
});
