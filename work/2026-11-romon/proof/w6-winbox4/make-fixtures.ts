// cspell:ignore noromon
/**
 * The W6 evidence as fixtures: fixtures/winbox-ipc/7.25.3-romon-winbox4.jsonl
 * from the files here, and fixtures/winbox-cdb/4.5-romon-list.json from the
 * second list as written and as WinBox saved it.
 *
 *   bun make-fixtures.ts <transcripts dir>
 *
 * Offline. Every saved password in the lists becomes PASSWORD; all else stays
 * byte for byte.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const transcripts = process.argv[2];
if (!transcripts) throw new Error("usage: make-fixtures.ts <transcripts dir>");
const here = (name: string) => readFileSync(join(import.meta.dir, name), "utf8");
const jsonl = (name: string) =>
	here(name)
		.trim()
		.split("\n")
		.map((l) => JSON.parse(l));
const fixtures = join(import.meta.dir, "../../../../fixtures");
const report = "work/2026-11-romon/proof/w6-winbox4/report.yaml";

// ── the relay ───────────────────────────────────────────────────────────
const CASE: Record<number, string> = {
	18291: "A, H, I",
	18292: "B",
	18293: "C",
	18295: "E",
	18297: "G",
};
const rows: unknown[] = [
	{
		provenance: {
			routeros_version: "7.25.3",
			client: "WinBox 4.5 for macOS, except in kinds sweep and idle-after-120: our own",
			lab: "two x86_64 CHRs on one socket link; ids and names are throwaway lab values",
			report,
			note: "decoded M2 entries; keys 7 and 8 of command 2001 were redacted before anything was written",
		},
	},
];
for (const s of jsonl("gui-sessions.jsonl")) {
	const name = CASE[s["agent port"]];
	rows.push({
		kind: "agent-login",
		case: name,
		user: s.user,
		refused: s.refused,
	});
	for (const c of s.connects)
		rows.push({
			kind: "connect",
			case: name,
			"reply after ms": c["reply after ms"],
			request: { entries: c.request },
			reply: { entries: c.reply },
		});
}
for (const m of jsonl("gui-neighbors.jsonl").slice(2))
	rows.push({ kind: "neighbors", dir: m.dir, tMs: m.tMs, entries: m.entries });
for (const c of JSON.parse(here("control-period.json")).cases)
	rows.push({
		kind: "sweep",
		"closed by": c["closed by"],
		"since target data s": c["since target data s"],
		"after the sweep before s": c["after the sweep before s"],
	});
for (const part of ["file", "single"])
	for (const c of JSON.parse(here(`control-${part}.json`)).cases)
		rows.push({
			kind: "idle-after-120",
			on: "link",
			case: c.case,
			"session stays": c["session stays"],
			"closed by": c["closed by"],
			"since agent data s": c["since agent data s"],
			"since target data s": c["since target data s"],
		});
for (const c of JSON.parse(here("control-direct.json")).cases)
	rows.push({
		kind: "idle-after-120",
		on: "direct session",
		case: c.case,
		"closed by the router after s": c["closed by the router after s"],
		"watched s": c["watched s"],
	});
writeFileSync(
	join(fixtures, "winbox-ipc/7.25.3-romon-winbox4.jsonl"),
	rows.map((r) => `${JSON.stringify(r)}\n`).join(""),
);

// ── the saved list ──────────────────────────────────────────────────────
const PASSWORD = "not-a-password";
const PASSWORD_ENTRY = Buffer.from([0x03, 0, 0, 0x21]);
function withoutPasswords(file: Buffer): string {
	const out = [file.subarray(0, 4)];
	for (let p = 4; p < file.length; ) {
		const size = file.readUInt32LE(p);
		const m = file.subarray(p + 4, p + 4 + size);
		const at = m.indexOf(PASSWORD_ENTRY);
		if (at < 0 || m.indexOf(PASSWORD_ENTRY, at + 1) >= 0)
			throw new Error("make-fixtures: not one password entry in a record");
		const old = m[at + 4] as number;
		const text = Buffer.from(old ? PASSWORD : "");
		const clean = Buffer.concat([
			m.subarray(0, at + 4),
			Buffer.from([text.length]),
			text,
			m.subarray(at + 5 + old),
		]);
		const length = Buffer.alloc(4);
		length.writeUInt32LE(clean.length);
		out.push(length, clean);
		p += 4 + size;
	}
	return Buffer.concat(out).toString("hex");
}
const list = (name: string) =>
	withoutPasswords(readFileSync(join(transcripts, "w6", name)));
writeFileSync(
	join(fixtures, "winbox-cdb/4.5-romon-list.json"),
	`${JSON.stringify(
		{
			provenance: {
				writer: "`written` by w6.ts, then opened in WinBox 4.5 for macOS, where a comment was changed, and `saved` by it",
				report,
				sanitization: `every saved password is ${PASSWORD}; addresses and names are lab values`,
			},
			written: list("w6-cases-2-as-written.cdb"),
			saved: list("w6-cases-2-saved-by-winbox.cdb"),
			// From the captures: the agent port WinBox connected to, and as whom.
			// D and F: the user saw `RoMON Agent doesn't exist`, and no connection came.
			cases: [
				{ target: "CASE A", port: 18291, login: "lab-agent" },
				{ target: "CASE B", port: 18292, login: "lab-agent-noromon" },
				{ target: "CASE C", port: 18293, login: "lab-agent-noromon" },
				{ target: "CASE D", port: null, login: null },
				{ target: "CASE E", port: 18295, login: "lab-agent" },
				{ target: "CASE F", port: null, login: null },
				{ target: "CASE G", port: 18297, login: "lab-agent" },
			],
		},
		null,
		"\t",
	)}\n`,
);
