// What the RouterOS console prints for a failed command.
//
// Schema under test: error-text in profiles/winbox-ipc/std-errors.yaml and
// messages in console-errors.yaml, against replies of seven CHR versions in
// fixtures/console-errors/rejections.jsonl.

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { buildWinboxDissectorShape } from "../../../src/tooling/winbox-dissector-shape";
import {
	expected,
	hasMessage,
	neighbors,
} from "../../../work/2026-12-console-errors/read-console-errors";
import { loadYamlDoc, repoPath } from "./m2-replay";

interface Message {
	text: string;
	errno?: number[];
	"errno-above"?: number;
	number?: "always";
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
	output: Record<"parser-errors" | "location", { pattern: string }>;
	messages: Record<string, Message[]>;
}>("profiles/winbox-ipc/console-errors.yaml");

const { versions, "tested-live": testedLive } = schema["versions-read"];
const messages = Object.values(schema.messages).flat();
const readRows = <T>(file: string) =>
	readFileSync(repoPath(`fixtures/console-errors/${file}`), "utf8")
		.trim()
		.split("\n")
		.map((line) => JSON.parse(line) as T);
const rejections = readRows<Rejection>("rejections.jsonl");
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
		.replaceAll("{text}", ".+")
		.replaceAll("{value}", "[^]*");
const patterns = messages.map((message) => {
	const text = pattern(message.text);
	const plain = new RegExp(`^${text}$`);
	const numbered = new RegExp(`^${text} \\((\\d+)\\)$`);
	const above = message["errno-above"] ?? Number.POSITIVE_INFINITY;
	return (line: string) => {
		const errno = 0xfe0000 + Number(line.match(numbered)?.[1]);
		if (message.errno?.includes(errno) || errno > above) return true;
		return message.number !== "always" && plain.test(line);
	};
});
const PARSER = new RegExp(schema.output["parser-errors"].pattern);
const LOCATION = new RegExp(schema.output.location.pattern);

const ERROR_COMMAND = / ?\(:error; line \d+\)$/;
const stripLocations = (line: string) => {
	let text = line.trim();
	while (LOCATION.test(text)) {
		const last = ERROR_COMMAND.test(text);
		text = text.replace(LOCATION, "");
		if (last) break;
	}
	return text;
};
const matches = (line: string) =>
	patterns.flatMap((test, i) => (test(line) ? [i] : []));
/** The steps in the comment above `output`. */
const lines = ({
	reply,
	versions: [version],
}: Pick<Rejection, "reply" | "versions">) => {
	const strip = version?.startsWith("6.")
		? (line: string) => line.trim()
		: stripLocations;
	const raw = reply.split("\n");
	for (const i of raw.keys()) {
		const rest = strip(raw.slice(i).join("\n"));
		const echoes = matches(rest).some((m) =>
			messages[m]?.text.includes("{value}"),
		);
		if (echoes) return [...raw.slice(0, i).map(strip), rest];
	}
	return raw.map(strip);
};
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
		for (const { text, errno = [] } of messages) {
			for (const number of errno) {
				expect(consoleText[number & 0xffff]).toMatch(
					new RegExp(`^${pattern(text)}$`),
				);
			}
		}
	});

	test("every text that reply-to-text gives is a message", () => {
		const numbers = [...consoleText.keys(), 15, 19, 0xffff];
		const texts = [
			...numbers.map((number) => render(0xfe0000 + number)),
			...[render(), render(0xfd0001), render(0x020001), render(0xfe0006, "x")],
		];
		for (const text of texts) {
			expect([text, matches(text ?? "")]).not.toEqual([text, []]);
		}
		// A text that always has a number is not a message without it.
		expect(matches("error")).toBeEmpty();
		expect(matches("no such item")).not.toBeEmpty();
		expect(matches("no such item (5)")).toBeEmpty();
	});

	test("numbers without a RouterOS name are labelled in the dissector", () => {
		const names = new Map(
			buildWinboxDissectorShape().valueTables.std_errors.map((e) => [
				e.value,
				e.name,
			]),
		);
		expect(names.get(0xfd0001)).toBe("interrupted");
		expect(names.get(0xfe0008)).toBe("value_0xfe0008");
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

describe("locations", () => {
	const strip = (reply: string) => reply.split("\n").map(stripLocations);

	test("can add up, follow a parser error or name an item", () => {
		expect(
			strip(
				"    input does not match any value of id (/a/b (id); line 1) (/a/b (router-id); line 1)",
			),
		).toEqual(["input does not match any value of id"]);
		expect(
			strip(
				"Script Error: expected message value (line 3 column 1) (:import; line 1)",
			),
		).toEqual(["Script Error: expected message value (line 3 column 1)"]);
		expect(
			PARSER.test("Script Error: expected message value (line 3 column 1)"),
		).toBe(true);
		expect(strip("interrupted (/system/script/job/remove *0 = *0)")).toEqual([
			"interrupted",
		]);
	});

	test("end at the one of :error, before the text of the script", () => {
		expect(strip("stop (/x; line 9) (:error; line 1)")).toEqual([
			"stop (/x; line 9)",
		]);
		expect(strip("Script Error: x (:error; line 3) (:import; line 1)")).toEqual(
			["Script Error: x"],
		);
	});

	test("mark every :error over SSH exec on v7", () => {
		const own = rejections.filter(
			(r) => r.via === "ssh-exec" && !diagnostics(r).length,
		);
		const v7 = own.filter((r) => !r.versions[0]?.startsWith("6."));
		expect(v7).not.toBeEmpty();
		for (const { reply } of v7) expect(reply).toMatch(ERROR_COMMAND);
	});

	test("do not span lines", () => {
		const text = "stop (/x\ncontinued; line 1)";
		expect(stripLocations(text)).toBe(text);
	});

	test("leave the text of a message alone", () => {
		for (const text of [
			"value of netmask out of range (0..32)",
			"no such item (4)",
			"syntax error (line 1 column 2)",
			"cannot open (/x)",
		]) {
			expect(strip(text)).toEqual([text]);
		}
	});
});

test("an echoed value can have spaces, be empty or have line breaks", () => {
	const mtu = rejections.filter((row) => /mtu="/.test(row.command));
	const texts = new Set(mtu.flatMap(diagnostics));
	expect(mtu.some((row) => lines(row)[0] === "before")).toBe(true);
	expect([...texts].sort()).toEqual(
		["", "15\nx", "15 x"].map(
			(value) => `invalid value ${value} for mtu, an integer required`,
		),
	);
});

describe("SSH exec exit status", () => {
	interface Run {
		command: string;
		fails: boolean;
		busy: boolean;
		reply: string;
		exit: Record<string, (number | null)[]>;
	}
	const runs = readRows<Run>("exit-status.jsonl");
	const isCrash = ({ command }: Run) => command.startsWith(":put before;");
	const isBackup = ({ command }: { command: string }) =>
		command.includes("backup");
	const affected = ["7.20.8", "7.21.5", "7.23.8", "7.24.8", "7.25.3"];
	/** How many runs returned 0, of how many. */
	const zeros = (rows: Run[], names: string[]) => {
		const all = rows.flatMap(({ exit }) => names.flatMap((v) => exit[v] ?? []));
		return [all.filter((status) => status === 0).length, all.length];
	};
	const failed = runs.filter((r) => r.fails && !isBackup(r) && !isCrash(r));

	test("a command that succeeded returned 0", () => {
		const good = runs.filter((r) => !r.fails);
		const [zero, total] = zeros(good, testedLive);
		expect(good).not.toBeEmpty();
		expect(zero).toBe(total);
	});

	test("7.20.8 to 7.25.3 return 0 for most failures while busy", () => {
		const busy = failed.filter((r) => r.busy);
		const idle = failed.filter((r) => !r.busy);
		expect(zeros(busy, affected)).toEqual([161, 175]);
		expect(zeros(idle, affected)).toEqual([17, 300]);
		for (const version of affected) {
			expect(zeros(busy, [version])[0]).toBeGreaterThan(25);
		}
		expect(zeros(failed, ["6.49.24", "7.26rc4"])[0]).toBe(0);
		expect(idle.some((r) => r.exit["7.21.5"]?.join() === "0,0,0,0,0")).toBe(
			true,
		);
	});

	test("6.49.24 and 7.20.8 return 0 for each failed backup", () => {
		const [zero, total] = zeros(runs.filter(isBackup), ["6.49.24", "7.20.8"]);
		expect(total).toBe(40);
		expect(zero).toBe(total);
		expect(zeros(runs.filter(isBackup), ["7.26rc4"])[0]).toBe(0);
		for (const { exit = {} } of rejections.filter(isBackup)) {
			for (const version of ["6.49.24", "7.20.8"]) {
				expect(exit[version] ?? 0).toBe(0);
			}
		}
	});

	test("a console crash leaves no text", () => {
		const [first, third] = runs.filter(isCrash);
		expect(first?.reply).toBe("before");
		expect(first?.exit["6.49.24"]).toEqual([126, 126, 126, 126, 126]);
		for (const version of affected) {
			expect(first?.exit[version]).toEqual([0, 0]);
			expect(third?.exit[version]).toEqual([null]);
		}
		expect(first?.exit["7.26rc4"]).toEqual([null]);
	});

	test("versions with a 0 among single attempts", () => {
		const wrong = testedLive.filter((version) =>
			rejections.some((r) => !isBackup(r) && r.exit?.[version] === 0),
		);
		expect(wrong).toEqual(affected);
	});
});

describe("read-console-errors", () => {
	test("compares an unread release with its nearest neighbors", () => {
		const near = (version: string) => neighbors(version, versions);
		expect(near("7.24.7")).toEqual(["7.24.7"]);
		expect(near("7.24.9")).toEqual(["7.24.8"]);
		expect(near("6.49.25")).toEqual(["6.49.24"]);
		expect(near("7.26")).toEqual(["7.26rc4"]);
		expect(near("7.27beta1")).toEqual(["7.26rc4"]);
		expect(near("7.22.1")).toEqual(["7.21.5", "7.23.4"]);
		expect(neighbors("7.23.7", ["7.23.4", "7.23.8", "7.25.3"])).toEqual([
			"7.23.4",
			"7.23.8",
		]);
	});

	test("does not expect later messages in an older branch", () => {
		const expects = (text: string, version: string) => {
			const message = messages.find((m) => m.text === text);
			if (!message) throw new Error(`No message "${text}".`);
			return expected(message, version, versions);
		};
		expect(expects("invalid array index", "7.24.9")).toBe(false);
		expect(expects("too many parallel jobs", "7.24.9")).toBe(false);
		expect(expects("too many parallel jobs", "7.25.4")).toBe(true);
		expect(expects("not an array", "6.49.25")).toBe(false);
		expect(expects("incomplete input: {text}", "6.49.25")).toBe(true);
		expect(expects(":break is not in a loop", "7.22.1")).toBeNull();
	});

	test("a text that only ends another one is not a message", () => {
		const program = (pointsTo: number) => {
			const pointer = Buffer.alloc(4);
			pointer.writeUInt32LE(0x8000000 + pointsTo);
			const bytes = Buffer.concat([
				Buffer.from("\0input not an array\0"),
				pointer,
			]);
			return {
				bytes,
				segments: [[0x8000000, 0, bytes.length]] as [number, number, number][],
			};
		};
		expect(hasMessage(program(1), "input not an array")).toBe(true);
		expect(hasMessage(program(1), "not an array")).toBe(false);
		expect(hasMessage(program(7), "not an array")).toBe(true);
		const unloaded = { ...program(7), segments: [] };
		expect(hasMessage(unloaded, "input not an array")).toBe(false);
	});
});
