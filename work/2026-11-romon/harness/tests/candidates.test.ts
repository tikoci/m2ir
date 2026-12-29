import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";

interface Row {
	id: string;
	claim: string;
	sources: string[];
	status: string;
	tested_by: string;
	conflicts_with?: string;
}
const load = <T>(name: string): T =>
	parse(readFileSync(join(import.meta.dir, "..", "..", name), "utf8")) as T;

test("candidates.yaml: every claim has a unique id, known sources, a status and a slice", () => {
	const ledger = load<Record<string, Row[]>>("candidates.yaml");
	const rows = ["overlay", "relay", "terminal", "cdb"].flatMap(
		(k) => ledger[k] ?? [],
	);
	const inventory = load<{ sources: Array<{ id: string }> }>(
		"source-inventory.yaml",
	);
	const { done, queued } = load<{
		slices: { done: string[]; queued: string[] };
	}>("handoff.yaml").slices;
	const slices = new Set([...done, ...queued].map((s) => s.split("-")[0]));
	const known = new Set(inventory.sources.map((s) => s.id));
	const ids = rows.map((r) => r.id);
	expect(new Set(ids).size).toBe(ids.length);
	for (const r of rows) {
		expect(r.claim.length).toBeGreaterThan(10);
		expect(r.sources.length).toBeGreaterThan(0);
		for (const s of r.sources)
			for (const id of s.match(/\bS\d+\b/g) ?? [])
				expect(known.has(id) ? id : `${r.id}: ${id}`).toBe(id);
		expect(
			"candidate observed discriminated corroborated promoted contradicted blocked".split(
				" ",
			),
		).toContain(r.status);
		for (const s of r.tested_by.split(", "))
			expect(slices.has(s) ? s : `${r.id}: ${s}`).toBe(s);
		if (r.conflicts_with) expect(ids).toContain(r.conflicts_with);
	}
});
