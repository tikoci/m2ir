/**
 * Which routers this track may write to without asking (plan, Budgets and
 * gates): a quickchr machine whose live name AND createdAt both match a record
 * in handoff.yaml `lab.machines`. A name alone is not enough, because names
 * get reused.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parse, parseDocument } from "yaml";

export const HANDOFF = join(import.meta.dir, "..", "handoff.yaml");

export interface LabMachine {
	name: string;
	createdAt: string;
}
export interface LiveMachine extends LabMachine {
	version: string;
	status: string;
	networks: Array<{ specifier: string; id: string; mac: string }>;
	captures?: Record<string, string>;
}

export function recordedMachines(path = HANDOFF): LabMachine[] {
	const doc = parse(readFileSync(path, "utf8")) as {
		lab: { machines: LabMachine[] };
	};
	return doc.lab.machines;
}

export function saveMachines(machines: LabMachine[], path = HANDOFF): void {
	const doc = parseDocument(readFileSync(path, "utf8"));
	doc.setIn(["lab", "machines"], doc.createNode(machines));
	writeFileSync(
		path,
		doc.toString({ lineWidth: 0, flowCollectionPadding: false }),
	);
}

export function liveMachines(): LiveMachine[] {
	const r = Bun.spawnSync(["quickchr", "list", "--json"]);
	if (!r.success) throw new Error(`quickchr list: ${r.stderr.toString()}`);
	return JSON.parse(r.stdout.toString()) as LiveMachine[];
}

/** The live machine, or a throw that says why it is not ours to write to. */
export function requireOwned(
	name: string,
	recorded: LabMachine[],
	live: LiveMachine[],
): LiveMachine {
	const m = live.find((x) => x.name === name);
	if (!m) throw new Error(`lab: no quickchr machine ${name}`);
	const r = recorded.find((x) => x.name === name);
	if (!r)
		throw new Error(
			`lab: ${name} is not in handoff.yaml lab.machines; a write needs the user's yes`,
		);
	if (r.createdAt !== m.createdAt)
		throw new Error(
			`lab: ${name} was created ${m.createdAt}, the record says ${r.createdAt}: not the same machine`,
		);
	return m;
}
