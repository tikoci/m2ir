import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	encBytes,
	encMsgArray,
	encodeM2,
	encStr,
	encStrArray,
	encU32,
	encU32Array,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { ProxyLog } from "../../../2026-11-jg-descriptors/winbox4/proxy-log.ts";
import { labSecret, readSecrets } from "../lab-secrets.ts";
import { findLeaks, REDACTED, redactM2 } from "../redact.ts";

const PASS = 'pa"ss/w+rd-Zz9';
const hex = (s: string) => Buffer.from(s).toString("hex");

/** Command 2001 to [2], written by hand from physical/nv-message.yaml. */
const CONNECT = new Uint8Array(
	Buffer.from(
		[
			"4d32",
			"0600ff09 07", // SYS_REQID u8 = 7
			"0700ff08 d1070000", // SYS_CMD u32 = 2001
			"0100ff88 0100 02000000", // SYS_TO u32[] = [2]
			"06000001", // key 6 = true
			`08000021 ${PASS.length.toString(16).padStart(2, "0")} ${hex(PASS)}`,
			`07000021 05 ${hex("alice")}`,
			"04000031 06 02bb00000002",
		]
			.join("")
			.replace(/\s/g, ""),
		"hex",
	),
);
const text = (x: unknown) => JSON.stringify(x);

describe("redactM2", () => {
	test("a connect request loses user and password, keeps the rest", () => {
		const m = redactM2(CONNECT, []);
		if (!m.ok) throw new Error(m.error);
		expect([m.reqId, m.to, m.cmd]).toEqual([7, [2], 2001]);
		expect(m.redacted.sort()).toEqual(["0x000007", "0x000008"]);
		expect(m.entries.find((e) => e.key === "0x000004")?.value).toBe(
			"hex:02bb00000002",
		);
		expect(text(m)).not.toContain("alice");
		expect(findLeaks(Buffer.from(text(m)), { p: PASS })).toEqual([]);
	});

	test("a retyped password field is still redacted by key", () => {
		const m = redactM2(
			encodeM2([
				encU32(0xff0007, 2001),
				encBytes(8, new TextEncoder().encode("bytes-not-string")),
			]),
			[],
		);
		expect(m.ok && m.redacted).toEqual(["0x000008"]);
	});

	test("a reply from the relay handler that echoes the login", () => {
		const reply = encodeM2([
			encU32Array(0xff0002, [2]),
			encStr(7, "alice"),
			encStr(8, "never-seen-before"),
		]);
		const out = text(redactM2(reply, [PASS]));
		expect(out).not.toContain("alice");
		expect(out).not.toContain("never-seen-before");
	});

	test("terminal login password, and RoMON secrets inside a row", () => {
		const login = redactM2(
			encodeM2([
				encU32(0xff0007, 0x0a0065),
				encStr(1, "terminal-pass"),
				encStr(2, "vt102"),
			]),
			[],
		);
		expect(login.ok && login.redacted).toEqual(["0x000001"]);
		const row = {
			entries: [
				{
					fullKey: 4,
					byte2: 0,
					keyId: 4,
					tcode: 0xa0,
					value: ["port-secret"],
				},
			],
		};
		const ports = redactM2(
			encodeM2([
				encU32Array(0xff0002, [2, 9, 127, 1]),
				encMsgArray(0xfe0002, [row]),
			]),
			[],
		);
		expect(ports.ok && ports.redacted).toEqual(["0xfe0002[0].0x000004"]);
		const settings = redactM2(
			encodeM2([
				encU32Array(0xff0001, [127, 2]),
				encStrArray(3, ["global-secret"]),
			]),
			[],
		);
		expect(text(settings)).not.toContain("global-secret");
		// Ping's `count` is a u32 at the same key.
		const ping = redactM2(
			encodeM2([encU32Array(0xff0001, [127, 2]), encU32(3, 5)]),
			[],
		);
		expect(ping.ok && ping.redacted).toEqual([]);
	});

	test("a known secret is redacted by value anywhere", () => {
		const m = redactM2(
			encodeM2([
				encU32(0xff0007, 1),
				encStr(0x77, `x${PASS}y`),
				encStrArray(0x78, ["a", PASS]),
			]),
			[PASS],
		);
		if (!m.ok) throw new Error(m.error);
		expect(m.entries.filter((e) => e.value === REDACTED).length).toBe(2);
	});

	test("undecodable: no bytes, not even in the error text", () => {
		const bad = new Uint8Array([...CONNECT, 9, 0, 0, 0x77]);
		const m = redactM2(bad, []);
		expect(m).toEqual({
			ok: false,
			error: `m2: unknown tcode 0x77 at off ${bad.length}`,
			length: bad.length,
		});
	});

	test("a secret too short to search for is refused", () => {
		expect(() => redactM2(CONNECT, ["short"])).toThrow("5 characters");
	});
});

describe("findLeaks", () => {
	const secrets = { target: PASS };
	const forms = (s: string | Buffer) =>
		findLeaks(Buffer.from(s as string), secrets).map((l) => l.form);

	test("text, JSON, URL, hex, UTF-16", () => {
		expect(forms(`x ${PASS} y`)).toContain("text");
		expect(forms(JSON.stringify({ v: PASS }))).toEqual(["json"]);
		expect(forms(`?p=${encodeURIComponent(PASS)}`)).toEqual(["url"]);
		expect(forms(hex(`..${PASS}..`).toUpperCase())).toEqual(["hex"]);
		expect(forms(hex(PASS).replace(/../g, "$& "))).toEqual(["hex"]);
		expect(forms(Buffer.from(PASS, "utf16le"))).toEqual(["utf-16le"]);
	});

	test("a list of decimal bytes", () => {
		const list = JSON.stringify([...Buffer.from(`x${PASS}y`)], null, 2);
		expect(findLeaks(Buffer.from(list), { p: PASS })).toEqual([
			{ secret: "p", form: "decimal" },
		]);
	});

	test("base64 at every alignment, wrapped and URL-safe", () => {
		for (const before of ["", "a", "ab", "abc"]) {
			const b = Buffer.from(`${before}${PASS}tail`);
			expect(forms(b.toString("base64"))).toEqual(["base64"]);
			expect(forms(b.toString("base64url"))).toEqual(["base64"]);
			expect(forms(b.toString("base64").replace(/.{10}/g, "$&\n"))).toEqual([
				"base64",
			]);
		}
	});

	test("clean text passes, and a leak never quotes the secret", () => {
		expect(forms("nothing here")).toEqual([]);
		expect(text(findLeaks(Buffer.from(PASS), secrets))).not.toContain(PASS);
	});
});

describe("proxy log", () => {
	test("a captured 2001 never reaches the log with its password", () => {
		const log = new ProxyLog(["lab-password"]);
		const line = text(log.message(CONNECT));
		expect(line).toContain('"withheld":true');
		expect(findLeaks(Buffer.from(line), { p: PASS })).toEqual([]);
		// The proxy has now learned it, so a later mention is caught by value.
		const later = text(log.message(encodeM2([encStr(0x99, PASS)])));
		expect(findLeaks(Buffer.from(later), { p: PASS })).toEqual([]);
		expect(text(log.raw(Buffer.from(`..${PASS}`)))).toContain("withheld");
	});

	test("an ordinary message keeps its exact bytes", () => {
		const plain = encodeM2([encU32(0xff0007, 7), encStr(1, "ether1")]);
		expect(new ProxyLog([]).message(plain)).toEqual({
			hex: Buffer.from(plain).toString("hex"),
		});
	});
});

describe("lab files", () => {
	test("credentials: created once, private file; the check fails closed", () => {
		const dir = mkdtempSync(join(tmpdir(), "romon-secrets-"));
		try {
			const path = join(dir, "secrets.json");
			const value = labSecret("target-user", path);
			expect(labSecret("target-user", path)).toBe(value);
			expect(readSecrets(path)).toEqual({ "target-user": value });
			expect(statSync(path).mode & 0o777).toBe(0o600);
			const check = (file: string, lab: string) =>
				Bun.spawnSync(
					["bun", join(import.meta.dir, "..", "check-redaction.ts"), file],
					{ env: { ...process.env, M2IR_ROMON_LAB: lab } },
				);
			const leg = join(dir, "step.jsonl");
			writeFileSync(leg, `{"v":"${Buffer.from(value).toString("base64")}"}`);
			const hit = check(leg, dir);
			expect(hit.exitCode).toBe(1);
			expect(hit.stderr.toString()).toContain("target-user as base64");
			expect(hit.stderr.toString()).not.toContain(value);
			writeFileSync(leg, "{}");
			expect(check(leg, dir).exitCode).toBe(0);
			expect(check(leg, join(dir, "empty")).exitCode).toBe(2);
			expect(check(join(dir, "missing"), dir).exitCode).toBe(2);
		} finally {
			rmSync(dir, { recursive: true });
		}
	});
});
