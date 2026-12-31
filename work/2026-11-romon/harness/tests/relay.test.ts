// cspell:ignore nnew madmin
import { describe, expect, spyOn, test } from "bun:test";
import { readFileSync } from "node:fs";
import { Socket } from "node:net";
import { parse } from "yaml";
import {
	ChunkConn,
	frameMessage,
} from "../../../2026-10-chr-extraction/ws3c/chunk.ts";
import {
	decodeM2,
	type EncEntry,
	encBytes,
	encodeM2,
	encStr,
	encU32,
	encU32Array,
	findEntry,
	type M2Message,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import type { CorrelatedTransport } from "../../../2026-11-winbox-attributes/harness/correlate.ts";
import { requireOwned } from "../lab-machines.ts";
import { findLeaks } from "../redact.ts";
import { isLinkRefusal } from "../refusal.ts";
import {
	AgentSession,
	connectFields,
	isLinkLogout,
	linkPath,
	parseRomonId,
	type TranscriptRecord,
} from "../relay.ts";
import { CursorProbe, NEW_PROMPT, plainText, Terminal } from "../terminal.ts";

const PASS = "Lab-target-password";
const TARGET = { romonId: "02:bb:00:00:00:02", user: "bob", pass: PASS };

/** A router that answers each request with what `answer` returns, in order. */
class FakeRouter implements CorrelatedTransport {
	readonly got: M2Message[] = [];
	private queue: Uint8Array[] = [];
	private wake: (() => void) | null = null;
	constructor(private readonly answer: (m: M2Message) => EncEntry[][]) {}
	async send(plain: Uint8Array): Promise<void> {
		const m = decodeM2(plain);
		this.got.push(m);
		for (const reply of this.answer(m)) this.push(reply);
	}
	push(entries: EncEntry[]): void {
		this.queue.push(encodeM2(entries));
		this.wake?.();
	}
	async recv(): Promise<Uint8Array> {
		while (this.queue.length === 0)
			await new Promise<void>((r) => {
				this.wake = r;
			});
		return this.queue.shift() as Uint8Array;
	}
}
const value = (m: M2Message, k: number) => findEntry(m, k)?.value;
const reqId = (m: M2Message) => encU32(0xff0006, value(m, 0xff0006) as number);

function session(router: FakeRouter) {
	const records: TranscriptRecord[] = [];
	const s = new AgentSession(router, 42, () => {}, {
		label: "agent",
		secrets: [PASS],
		onRecord: (r) => records.push(r),
		requestTimeoutMs: 200,
	});
	return { s, records };
}
const logout = (from: number[]) => [
	encU32(0xff0007, 0xfe0014),
	encU32Array(0xff0002, from),
];

describe("relay client", () => {
	test("the connect request has exactly these bytes", () => {
		expect(Buffer.from(encodeM2(connectFields(TARGET))).toString("hex")).toBe(
			[
				"4d32",
				"06000001",
				`0800002113${Buffer.from(PASS).toString("hex")}`,
				`0700002103${Buffer.from("bob").toString("hex")}`,
				"040000310602bb00000002",
			].join(""),
		);
	});

	test("bad RoMON ids are refused", () => {
		for (const id of [
			"",
			"02:bb:00:00:00",
			"02-bb-00-00-00-02",
			"zz:bb:00:00:00:02",
		])
			expect(() => parseRomonId(id)).toThrow("bad RoMON id");
	});

	test("connect, then a routed request; a push in front of the reply is kept", async () => {
		const router = new FakeRouter((m) =>
			value(m, 0xff0007) === 2001
				? [logout([0xff0003, 9]), [reqId(m), encU32(0xfe0001, 5)]]
				: [[reqId(m), encStr(0x16, "7.25.3")]],
		);
		const { s, records } = session(router);
		const c = await s.connect(connectFields(TARGET));
		if (c.status !== "open") throw new Error(c.status);
		expect(c.link).toBe(5);
		await s.request(linkPath(c.link, [13, 4]), 7);
		expect(router.got.map((m) => value(m, 0xff0001))).toEqual([
			[2],
			[2, 5, 13, 4],
		]);
		const pushed = s.take((r) => r.cmd === 0xfe0014);
		expect(pushed.length).toBe(1);
		const push = pushed[0];
		if (!push) throw new Error("no push");
		expect(isLinkLogout(push, 9)).toBe(true);
		expect(isLinkLogout(push, 5)).toBe(false);
		const from = (id: number) => ({ ...push, from: [0xff0003, id] });
		expect(isLinkLogout(from(0x400), 0x405)).toBe(true);
		expect(isLinkLogout(from(0x506), 0x506)).toBe(true);
		expect(isLinkLogout(from(0x506), 0x405)).toBe(false);
		expect(isLinkLogout(from(0x400), 0x505)).toBe(false);
		// The transcript: routes kept, credentials gone, no bytes.
		expect(records.map((r) => r.path)).toEqual([
			[2],
			[0xff0003, 9],
			null,
			[2, 5, 13, 4],
			null,
		]);
		const out = JSON.stringify(records);
		expect(findLeaks(Buffer.from(out), { target: PASS })).toEqual([]);
		expect(out).not.toMatch(/bob|plaintextHex/);
		expect(records[0]?.redacted.sort()).toEqual(["0x000007", "0x000008"]);
		await Promise.race([s.close(), Bun.sleep(10)]);
	});

	test("refusal and silence are outcomes, not exceptions", async () => {
		const refuse = session(
			new FakeRouter((m) => [
				[
					reqId(m),
					encU32(0xff0004, 2),
					encU32(0xff0008, 0xfe0006),
					encStr(0xff0009, "timeout"),
				],
			]),
		);
		expect(await refuse.s.connect(connectFields(TARGET))).toMatchObject({
			status: "refused",
			errno: 0xfe0006,
			errstr: "timeout",
		});
		const silent = session(new FakeRouter(() => []));
		expect((await silent.s.connect([], { timeoutMs: 30 })).status).toBe(
			"timeout",
		);
	});
});

describe("a refusal without a request id", () => {
	const refusal = (from: number[], errno = 0xfe0002) => [
		encU32Array(0xff0002, from),
		encU32(0xff0008, errno),
		encU32(0xff0004, 2),
	];
	test("answers the request for the same path", async () => {
		const { s } = session(new FakeRouter(() => [refusal([2, 9, 24, 1])]));
		expect(await s.request([2, 9, 24, 1], 7)).toMatchObject({
			status: "router-error",
			errno: 0xfe0002,
			rx: { reqId: null },
		});
	});
	test("does not answer another path, and a push is not a refusal", async () => {
		const { s } = session(
			new FakeRouter(() => [
				refusal([2, 8, 24, 1]),
				[encU32Array(0xff0002, [2, 9, 24, 1]), encU32(0xff0007, 0xfe000b)],
			]),
		);
		const r = await s.request([2, 9, 24, 1], 7, [], { timeoutMs: 30 });
		expect(r.status).toBe("timeout");
		expect(s.take(() => true).length).toBe(2);
	});
	test("a message with a command is not one", () => {
		const entries = [
			{ key: "0xff0002", value: [2, 9, 24, 1] },
			{ key: "0xff0004", value: 2 },
			{ key: "0xff0008", value: 0xfe0002 },
		];
		expect(isLinkRefusal(entries, [2, 9, 24, 1])).toBe(true);
		for (const key of ["0xff0006", "0xff0007"])
			expect(
				isLinkRefusal([...entries, { key, value: 5 }], [2, 9, 24, 1]),
			).toBe(false);
		expect(isLinkRefusal(entries, [2, 9, 24, 10])).toBe(false);
	});
	test("another error, or a path without a link, is not one", async () => {
		const cases: [number[], number?][] = [[[2, 9, 24, 1], 0xfe0009], [[24, 1]]];
		for (const [path, errno] of cases) {
			const { s } = session(new FakeRouter(() => [refusal(path, errno)]));
			const r = await s.request(path, 7, [], { timeoutMs: 30 });
			expect(r.status).toBe("timeout");
		}
	});
});

describe("terminal", () => {
	const DATA = 0x0a0067;
	const output = (id: number, s: string, path = [2, 5, 76]) => [
		encU32Array(0xff0002, path),
		encU32(0xff0007, DATA),
		encU32(0xfe0001, id),
		encBytes(2, new TextEncoder().encode(s)),
	];
	const open = async (router: FakeRouter) => {
		const { s, records } = session(router);
		const { terminal } = await Terminal.open(s, { prefix: [2, 5], pass: PASS });
		if (!terminal) throw new Error("no terminal");
		return { t: terminal, records };
	};
	const login = (m: M2Message) =>
		value(m, 0xff0007) === 0x0a0065 ? [[reqId(m), encU32(0xfe0001, 3)]] : [];

	test("the size, the type and the password go where the router reads them", async () => {
		const router = new FakeRouter(login);
		const { t, records } = await open(router);
		const sent = router.got[0] as M2Message;
		expect([5, 6, 7].map((k) => value(sent, k))).toEqual([80, 25, "vt102"]);
		expect(value(sent, 1)).toBe(PASS);
		expect(JSON.stringify(records)).not.toContain(PASS);
		// No ready signal: output comes without one.
		expect(router.got.length).toBe(1);
		await t.resize(120, 40);
		const resize = router.got[1] as M2Message;
		expect(value(resize, 0xff0007)).toBe(0x0a0068);
		expect([0xfe0001, 5, 6].map((k) => value(resize, k))).toEqual([3, 120, 40]);
	});

	test("NEW_PROMPT tells the forms of terminal.yaml apart", () => {
		const url = new URL(
			"../../../../profiles/winbox-ipc/terminal.yaml",
			import.meta.url,
		);
		const forms = parse(readFileSync(url, "utf8"))["new-prompt"] as Record<
			string,
			string
		>;
		expect(
			Object.entries(forms).map(([k, s]) => [k, NEW_PROMPT.test(`x${s}[`)]),
		).toEqual([
			["new", true],
			["new-without-color", true],
			["drawn-again", false],
		]);
	});

	test("interrupt waits for a prompt that is new", async () => {
		const prompt = "[lab@romon] > ";
		const fresh = `\r\r\r\x1b[9999B\x1b[K${prompt}`;
		const router = new FakeRouter(login);
		const { t } = await open(router);
		router.push(output(3, fresh));
		expect(await t.readUntil((x) => x === "prompt", 500)).toBe("prompt");
		await t.type(":delay 9s\r");
		// Not enough: the old prompt, with a line end, or drawn again by the echo
		// of a long command.
		expect(await t.interrupt(60)).toBe("busy");
		router.push(output(3, "\r\n"));
		expect(await t.interrupt(60)).toBe("busy");
		router.push(output(3, `\r${prompt}:delay\r\n\r${prompt}`));
		expect(await t.interrupt(60)).toBe("busy");
		// Drawn again after a message for the console, as the router does it.
		router.push(output(3, `\r\x1b[K a line\x1b[K\r\n\r\x1b[9999B${prompt}`));
		expect(await t.interrupt(60)).toBe("busy");
		// As the router prints it, with and without `interrupted`, and as it does
		// for a login without color.
		for (const s of [
			`\r${fresh}`,
			`\rinterrupted\r\n${fresh}`,
			`\r\n\r\r\r\x1b[9999B${prompt}`,
		]) {
			router.push(output(3, ":delay 9s\r\n"));
			setTimeout(() => router.push(output(3, s)), 30);
			expect(await t.interrupt(500)).toBe("prompt");
		}
		router.push(output(3, "\rinterrupted\r\n"));
		expect(await t.interrupt(60)).toBe("busy");
		// New, but of an earlier command, and not read yet.
		router.push(output(3, fresh));
		await Bun.sleep(20);
		await t.type(":delay 9s\r");
		expect(await t.interrupt(60)).toBe("busy");
	});

	test("interrupt returns at once when the router closes the terminal", async () => {
		const router = new FakeRouter(login);
		const { t } = await open(router);
		router.push([
			encU32Array(0xff0002, [2, 5, 76]),
			encU32(0xff0007, 0x0a0066),
			encU32(0xfe0001, 3),
		]);
		const t0 = performance.now();
		expect(await t.interrupt(2000)).toBe("closed");
		expect(performance.now() - t0).toBeLessThan(1000);
	});

	test("a login the router refused is not a prompt", async () => {
		const router = new FakeRouter(login);
		const { t } = await open(router);
		router.push(output(3, "Login failed, incorrect username or password\r\n"));
		router.push(output(3, "\r\nLogin: "));
		expect(await t.readUntil((x) => x !== "busy", 500)).toBe("login");
	});

	test("login through a link; probes answered; acknowledgement is a byte total", async () => {
		const router = new FakeRouter(login);
		const { t, records } = await open(router);
		expect(value(router.got[0] as M2Message, 0xff0001)).toEqual([2, 5, 76]);
		router.push(output(3, "\x1b[H\x1b[9999B\x1bZ\x1b[6n"));
		router.push(output(4, "another terminal's output"));
		router.push(output(3, "[admin@x] > "));
		expect(await t.readUntil((x) => x === "prompt", 500)).toBe("prompt");
		const total = "\x1b[H\x1b[9999B\x1bZ\x1b[6n[admin@x] > ".length;
		expect(t.received).toBe(total);
		const sent = router.got.map((m) => ({
			input:
				value(m, 2) instanceof Uint8Array
					? Buffer.from(value(m, 2) as Uint8Array).toString()
					: null,
			ack: value(m, 3),
		}));
		expect(sent).toContainEqual({
			input: "\x1b[?1;0c\x1b[25;1R",
			ack: total,
		});
		expect(sent.at(-1)).toEqual({ input: null, ack: total });
		expect(
			findLeaks(Buffer.from(JSON.stringify(records)), { p: PASS }),
		).toEqual([]);
	});

	test("never types into a password change, probe answers included", async () => {
		const router = new FakeRouter(login);
		const { t } = await open(router);
		router.push(
			output(
				3,
				"Change your password (Ctrl-C to skip)\r\n\x1b[6nnew password> ",
			),
		);
		expect(await t.readUntil((x) => x === "change-password", 500)).toBe(
			"change-password",
		);
		await expect(t.type("/quit\r")).rejects.toThrow("password change");
		expect(router.got.some((m) => value(m, 2) instanceof Uint8Array)).toBe(
			false,
		);
		await t.type("\x03");
		expect(value(router.got.at(-1) as M2Message, 2)).toEqual(
			new Uint8Array([3]),
		);
	});

	test("cursor probe: a sequence split across messages, width after height", () => {
		const p = new CursorProbe(80, 25);
		expect(p.feed("\x1b[H\x1b[99")).toBe("");
		expect(p.feed("99B\x1b[6n")).toBe("\x1b[25;1R");
		expect(p.feed("\x1bD\x1b[9999A\x1b[6n")).toBe("\x1b[1;1R");
		expect(p.feed("\x1b[H\x1b[9999C\x1b[6n")).toBe("\x1b[1;80R");
		expect(plainText("\x1b[m\x1b[36madmin\x1b[m")).toBe("admin");
	});
});

describe("lab ownership", () => {
	const live = {
		name: "romon-agent",
		createdAt: "2026-12-29T22:00:00.000Z",
		version: "7.25.3",
		status: "running",
		networks: [],
	};
	const record = { name: live.name, createdAt: live.createdAt };
	test("needs the name and createdAt to match a record", () => {
		expect(requireOwned("romon-agent", [record], [live])).toBe(live);
		expect(() => requireOwned("romon-agent", [], [live])).toThrow(
			"needs the user's yes",
		);
		expect(() =>
			requireOwned(
				"romon-agent",
				[{ ...record, createdAt: "2026-01-01T00:00:00.000Z" }],
				[live],
			),
		).toThrow("not the same machine");
		expect(() => requireOwned("romon-agent", [record], [])).toThrow(
			"no quickchr machine",
		);
	});
});

describe("a login that does not finish", () => {
	/** A server that sends `chunk` every 20 ms once somebody connects. */
	async function giveUp(chunk: string) {
		const closed = Promise.withResolvers<void>();
		let ticks: Timer | undefined;
		let sent = 0;
		const server = Bun.listen({
			hostname: "127.0.0.1",
			port: 0,
			socket: {
				open(s) {
					ticks = setInterval(() => {
						sent += s.write(chunk);
					}, 20);
				},
				data() {},
				close: () => closed.resolve(),
			},
		});
		const t0 = performance.now();
		try {
			await expect(
				AgentSession.open(
					{ host: "127.0.0.1", port: server.port, user: "bob", pass: PASS },
					{ label: "direct", secrets: [PASS], loginTimeoutMs: 200 },
				),
			).rejects.toThrow("login deadline");
			await closed.promise;
			return { ms: performance.now() - t0, sent };
		} finally {
			clearInterval(ticks);
			server.stop(true);
		}
	}

	// The first byte announces 100 bytes, more than come before the deadline.
	test.each([
		["silent", ""],
		["busy, but never done", "\x64"],
	])("%s: its socket is closed at the deadline", async (_, chunk) => {
		const { ms, sent } = await giveUp(chunk);
		expect(sent > 0).toBe(chunk !== "");
		expect(ms).toBeGreaterThan(190);
		expect(ms).toBeLessThan(1000);
	});

	test("a router that answers with MSCHAP does not keep the socket", async () => {
		const closed = Promise.withResolvers<void>();
		const server = Bun.listen({
			hostname: "127.0.0.1",
			port: 0,
			socket: {
				open(s) {
					s.write(frameMessage(0x06, new Uint8Array(33)));
				},
				data() {},
				close: () => closed.resolve(),
			},
		});
		try {
			await expect(
				AgentSession.open(
					{ host: "127.0.0.1", port: server.port, user: "bob", pass: PASS },
					{ label: "direct", secrets: [PASS] },
				),
			).rejects.toThrow("MSCHAP");
			await closed.promise;
		} finally {
			server.stop(true);
		}
	});

	test("nothing is connected once the limit has passed", async () => {
		// Nothing here reaches the network: a connect throws instead.
		const connects = spyOn(Socket.prototype, "connect").mockImplementation(
			() => {
				throw new Error("connect called");
			},
		);
		try {
			const open = (signal?: AbortSignal) =>
				ChunkConn.open("127.0.0.1", 1, 1000, signal);
			await expect(
				open(AbortSignal.abort(new Error("too late"))),
			).rejects.toThrow("too late");
			expect(connects).toHaveBeenCalledTimes(0);
			// The spy does see an open that gets as far as connecting.
			await expect(open()).rejects.toThrow("connect called");
			expect(connects).toHaveBeenCalledTimes(1);
		} finally {
			connects.mockRestore();
		}
	});
});
