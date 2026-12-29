// cspell:ignore centrs
/**
 * L0 S5 and S6: discovery from both routers, then again with the agent's own
 * sniffer on ether2 for the RoMON EtherType. Reads only.
 *
 *   bun discover.ts
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { AGENT, TARGET } from "../../harness/lab.ts";
import { Router } from "../../harness/lab-setup.ts";

const save = (name: string, value: unknown) =>
	writeFileSync(
		join(import.meta.dir, name),
		`${JSON.stringify(value, null, "\t")}\n`,
	);
const agent = new Router(AGENT);
const target = new Router(TARGET);
const discover = (r: Router) =>
	r.rest("POST", "/tool/romon/discover", { duration: "6s" });

const [fromAgent, fromTarget] = await Promise.all([
	discover(agent),
	discover(target),
]);
save("control-discover.json", { [AGENT]: fromAgent, [TARGET]: fromTarget });

type Row = Record<string, string>;
const [sniffed, meanwhile] = await Promise.all([
	agent.rest("POST", "/tool/sniffer/quick", {
		interface: "ether2",
		"mac-protocol": "0x88bf",
		duration: "8s",
	}),
	discover(agent),
]);
const directions: Record<string, number> = {};
for (const row of sniffed as Row[]) {
	const key = `${row["dir"]} ${row["src-mac"]} ${row["dst-mac"]}`;
	directions[key] = (directions[key] ?? 0) + 1;
}
save("control-sniffer.json", {
	note: "rows per direction, source and destination over every print section",
	directions,
	last: (sniffed as Row[]).at(-1),
	"discovery at the same time": (meanwhile as Row[]).at(-1),
});
