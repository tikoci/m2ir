// ZeroTier [149,*] replay on 7.25.3 arm64.
//
// The schema entries under test are zerotier-* in
// profiles/winbox-ipc/gui-handlers.yaml. The wire bytes live in
// fixtures/winbox-ipc/7.25.3-zerotier.json (identities are placeholders).
//
// Rule: expected names come from the YAML, never from hardcoded labels. The
// mini parser (./m2-replay.ts) is independent of the work/ harness decoder.

import { describe, expect, test } from "bun:test";
import { parseXarg } from "../../../work/2026-10-chr-extraction/ws3c/probe";
import {
	decodeFixtureEntries,
	type FixtureEntry,
	findEntry,
	hexBytes,
	loadFixture,
	loadYamlDoc,
	required,
	requiredEntry,
	rowsOf,
} from "./m2-replay";

interface FieldDef {
	name: string;
	tcode: string;
	confidence?: string;
}

interface Handler {
	"sys-to": number[];
	fields: Record<string, Record<string, FieldDef>>;
	commands?: Record<string, { name: string }>;
}

const { handlers } = loadYamlDoc<{ handlers: Record<string, Handler> }>(
	"profiles/winbox-ipc/gui-handlers.yaml",
);
const errorDoc = loadYamlDoc<Record<string, unknown>>(
	"profiles/winbox-ipc/std-errors.yaml",
);
const fixture = loadFixture("7.25.3-zerotier.json");

const WIRE: Record<string, string[]> = {
	bool: ["0x0", "0x1"],
	u32: ["0x8", "0x9"],
	string: ["0x20", "0x21"],
	message: ["0x28", "0x29"],
	u32_array: ["0x88"],
	string_array: ["0xa0"],
	message_array: ["0xa8"],
};

function record(id: string) {
	return required(
		fixture.records.find((r) => r.id === id),
		id,
	);
}

function rows(id: string): FixtureEntry[][] {
	const entries = decodeFixtureEntries(record(id).hex);
	return rowsOf(requiredEntry(entries, "0xfe0002", "rows"));
}

function fieldFor(handler: Handler, key: string): FieldDef | undefined {
	const n = Number(key);
	const group = n >> 16 === 0xfe ? "namespace-session" : "namespace-user";
	return handler.fields[group]?.[String(n & 0xffff)];
}

/** The wire key of a field, looked up by its schema name. */
function keyOf(handler: Handler, name: string): string {
	const hit = Object.entries(
		required(handler.fields["namespace-user"], "namespace-user"),
	).find(([, f]) => f.name === name);
	const [field] = required(hit, name);
	return `0x${Number(field).toString(16).padStart(6, "0")}`;
}

const ROUTES = [
	["zerotier-instance-149-1", "instance-getall"],
	["zerotier-controller-network-149-3", "controller-network-getall"],
	["zerotier-controller-member-149-4", "controller-member-getall"],
	["zerotier-peer-149-5", "peer-getall"],
	["zerotier-peer-hint-149-6", "peer-hint-getall"],
] as const;

describe("zerotier [149,*] replay (7.25.3)", () => {
	test("fixture hex decodes to the recorded entries", () => {
		for (const r of fixture.records)
			expect(decodeFixtureEntries(r.hex)).toEqual(r.entries);
	});

	test.each(ROUTES)("%s names and types every wire field", (name, id) => {
		const handler = required(handlers[name], name);
		expect(record(`${id}-tx`).to).toEqual(handler["sys-to"]);
		const got = rows(`${id}-rx`);
		expect(got.length).toBeGreaterThan(0);
		for (const row of got)
			for (const e of row) {
				if (e.key === "0xfe0001") continue; // row id
				const field = required(fieldFor(handler, e.key), `${name} ${e.key}`);
				expect(required(WIRE[field.tcode], field.tcode)).toContain(e.tcode);
				expect(field.confidence).toBeUndefined();
			}
	});

	test("backup-priorities round-trips as id/priority pairs and bonds", () => {
		const inst = required(handlers["zerotier-instance-149-1"], "instance");
		const key = keyOf(inst, "backup-priorities");
		const sent = requiredEntry(
			decodeFixtureEntries(record("instance-set-backup-priorities-tx").hex),
			key,
			"SETOBJ",
		);
		expect(sent.value).toEqual([3, 1, 4, 2]);
		const [row] = rows("instance-getall-rx");
		expect(requiredEntry(required(row, "zt1"), key, "GETALL").value).toEqual(
			sent.value,
		);
		const peer = required(handlers["zerotier-peer-149-5"], "peer");
		const bonded = keyOf(peer, "bonded");
		const role = keyOf(peer, "role");
		const leaves = rows("peer-getall-rx").filter(
			(r) => findEntry(r, role)?.value === "LEAF",
		);
		expect(leaves.map((r) => findEntry(r, bonded)?.value)).toEqual([true]);
	});

	test("peer hints pair each address with a port", () => {
		const hint = required(handlers["zerotier-peer-hint-149-6"], "hint");
		const [row] = rows("peer-hint-getall-rx");
		const r = required(row, "hint row");
		const addresses = rowsOf(requiredEntry(r, keyOf(hint, "addresses"), "a"));
		const ports = requiredEntry(r, keyOf(hint, "ports"), "p").value;
		expect(ports).toEqual([9993, 9993]);
		expect(addresses).toHaveLength(2);
	});

	test("moon commands reach their own argument checks", () => {
		const inst = required(handlers["zerotier-instance-149-1"], "instance");
		for (const [id, name, message] of [
			[
				"moon-json-no-address",
				"update-moon-json",
				"must specify at least one address",
			],
			["moon-export-unknown", "export-moon", "unknown moon identifier"],
			["moon-orbit-bad-seed", "orbit-moon", "invalid moon seed"],
		] as const) {
			const cmd = required(record(`${id}-tx`).cmd ?? undefined, id);
			expect(inst.commands?.[String(cmd)]?.name).toBe(name);
			const reply = decodeFixtureEntries(record(`${id}-rx`).hex);
			expect(requiredEntry(reply, "0xff0009", id).value).toBe(message);
		}
	});

	test("an unknown command is NOTALLOWED and [149,2] is NOTIMP", () => {
		for (const [id, name] of [
			["unknown-command-rx", "ERROR_NOTALLOWED"],
			["handler-2-getall-rx", "ERROR_NOTIMP"],
		] as const) {
			const errno = requiredEntry(
				decodeFixtureEntries(record(id).hex),
				"0xff0008",
				id,
			).value as number;
			const table = Object.values(errorDoc).find(
				(v): v is Record<string, { "canonical-name": string }> =>
					typeof v === "object" && v !== null && String(errno) in v,
			);
			expect(table?.[String(errno)]?.["canonical-name"]).toBe(name);
		}
	});

	test("each reply answers the request recorded before it", () => {
		for (const r of fixture.records)
			expect(requiredEntry(r.entries, "0xff0006", r.id).value).toBe(r.reqId);
		for (let i = 0; i < fixture.records.length; i += 2)
			expect(fixture.records[i + 1]?.reqId).toBe(fixture.records[i]?.reqId);
	});

	test("no key material in the fixture", () => {
		const inst = required(handlers["zerotier-instance-149-1"], "instance");
		for (const row of rows("instance-getall-rx"))
			expect(requiredEntry(row, keyOf(inst, "identity"), "f2").value).toMatch(
				/^[0-9a-f]{10}:0:0{128}:f{128}$/,
			);
		for (const r of fixture.records) {
			const text = Buffer.from(hexBytes(r.hex)).toString("latin1");
			for (const [identity] of text.matchAll(/[0-9a-f]{10}:0:[0-9a-f:]+/g))
				expect(identity).toMatch(/^[0-9a-f]{10}:0:0{128}(:f{128})?$/);
		}
	});
});

describe("probe --xarg", () => {
	test("encodes the Prfx message array of update-moon-json", () => {
		const e = parseXarg("3=msga:0xfeff20=ip:198.51.100.4+0xfeff25=u32:30");
		expect(e.fullKey).toBe(3);
		expect(e.value).toMatchObject([
			{
				entries: [
					{ fullKey: 0xfeff20, value: 0x046433c6 },
					{ fullKey: 0xfeff25, value: 30 },
				],
			},
		]);
	});

	test("an empty u32a is an empty array", () => {
		expect(parseXarg("10=u32a:").value).toEqual([]);
	});

	test.each([
		"3",
		"3=u32",
		"x=u32:1",
		"3=u32:",
		"3=u32:-1",
		"3=u32a:1,,2",
		"3=ip:198.51.100",
		"3=ip:198.51.100.256",
		"3=ip6:zz",
		"3=bytes:abc",
		"3=nope:1",
	])("rejects %s", (spec) => {
		expect(() => parseXarg(spec)).toThrow("--xarg");
	});
});
