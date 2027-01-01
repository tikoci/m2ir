// cspell:ignore centrs noromon nowinbox nossh
/**
 * L0: enable RoMON and create the lab's groups and users, over REST. In the
 * ring (lab.ts) also RoMON on the middle router, and the direct link between
 * agent and target disabled, so that the way to the target has two hops.
 *
 *   bun lab-setup.ts <evidence dir>
 *
 * Every write checks ownership first (lab-machines.ts) and goes through
 * `centrs explain` with a placeholder password. Passwords are only in request
 * bodies and lab-secrets.ts. quickchr's managed logins are saved there too, so
 * the redaction check looks for them.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { AGENT, MIDDLE, TARGET } from "./lab.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "./lab-machines.ts";
import { labSecret, saveSecret } from "./lab-secrets.ts";

type Json = Record<string, unknown>;

export class Router {
	readonly #base: string;
	readonly #authorization: string;
	constructor(readonly name: string) {
		const r = Bun.spawnSync(["quickchr", "env", name, "--json"]);
		if (!r.success) throw new Error(`quickchr env ${name} failed`);
		const env = JSON.parse(r.stdout.toString()) as Record<string, string>;
		const auth = env["QUICKCHR_AUTH"] ?? "";
		saveSecret(`${name}/managed`, auth.slice(auth.indexOf(":") + 1));
		this.#base = env["QUICKCHR_REST_BASE"] ?? "";
		this.#authorization = `Basic ${btoa(auth)}`;
	}
	async rest(method: string, path: string, body?: Json): Promise<unknown> {
		const r = await fetch(this.#base + path, {
			method,
			headers: {
				authorization: this.#authorization,
				"content-type": "application/json",
			},
			...(body ? { body: JSON.stringify(body) } : {}),
			signal: AbortSignal.timeout(30_000),
		});
		const text = await r.text();
		if (!r.ok)
			throw new Error(`${this.name} ${method} ${path}: ${r.status} ${text}`);
		return text ? JSON.parse(text) : null;
	}
}

const FULL =
	"local,telnet,ssh,ftp,reboot,read,write,policy,test,winbox,password,web,sniff,sensitive,api,romon,rest-api";
const without = (policy: string) =>
	FULL.split(",")
		.filter((p) => p !== policy)
		.join(",");

interface Write {
	router: string;
	path: string;
	body: Json;
	method: "POST" | "PUT";
}
const group = (router: string, name: string, policy: string): Write => ({
	router,
	method: "PUT",
	path: "/user/group",
	body: { name, policy: without(policy) },
});
const user = (router: string, name: string, groupName: string): Write => ({
	router,
	method: "PUT",
	path: "/user",
	body: { name, group: groupName },
});
const enable = (router: string): Write => ({
	router,
	method: "POST",
	path: "/tool/romon/set",
	body: { enabled: "yes" },
});

const recorded = recordedMachines().map((m) => m.name);
const RING_WRITES: Write[] = [
	{
		router: AGENT,
		method: "POST",
		path: "/interface/set",
		body: { numbers: "ether3", disabled: "yes" },
	},
	enable(MIDDLE),
];
const WRITES: Write[] = [
	...(recorded.includes(MIDDLE) ? RING_WRITES : []),
	enable(AGENT),
	enable(TARGET),
	group(AGENT, "lab-noromon", "romon"),
	group(TARGET, "lab-nowinbox", "winbox"),
	group(TARGET, "lab-nossh", "ssh"),
	user(AGENT, "lab-agent", "full"),
	user(AGENT, "lab-agent-noromon", "lab-noromon"),
	user(TARGET, "lab-target", "full"),
	user(TARGET, "lab-target-nowinbox", "lab-nowinbox"),
	user(TARGET, "lab-target-nossh", "lab-nossh"),
];

function commandText(w: Write): string {
	const verb = w.method === "PUT" ? "/add" : "";
	const args = Object.entries(w.body).map(([k, v]) => `${k}=${v}`);
	if (w.path === "/user") args.push("password=PLACEHOLDER");
	return `${w.path}${verb} ${args.join(" ")}`;
}

export function explain(command: string): Json {
	const r = Bun.spawnSync(["centrs", "explain", command, "--json"]);
	const { ok, data } = JSON.parse(r.stdout.toString()) as {
		ok: boolean;
		data?: { verdict?: string };
	};
	return { command, ok, verdict: data?.verdict };
}

/** Session times and addresses say nothing about RoMON and change every run. */
const strip = (rows: unknown): unknown =>
	Array.isArray(rows)
		? rows.map(({ when: _w, "last-logged-in": _l, ...rest }: Json) => rest)
		: rows;

async function snapshot(r: Router): Promise<Json> {
	const paths = [
		"/tool/romon",
		"/tool/romon/port",
		"/system/device-mode",
		"/user/active",
		"/user/group",
		"/user",
	];
	const rows = await Promise.all(
		paths.map(async (p) => [p, strip(await r.rest("GET", p))]),
	);
	return Object.fromEntries(rows) as Json;
}

if (import.meta.main) {
	const out = process.argv[2];
	if (!out) throw new Error("usage: lab-setup.ts <evidence dir>");
	mkdirSync(out, { recursive: true });
	const save = (name: string, value: unknown) =>
		writeFileSync(join(out, name), `${JSON.stringify(value, null, "\t")}\n`);

	const explained = WRITES.map((w) => explain(commandText(w)));
	save("explain.json", explained);
	if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
		throw new Error("centrs rejected a command; see explain.json");

	const routers = new Map(recorded.map((n) => [n, new Router(n)]));
	const snapshots = async () =>
		Object.fromEntries(
			await Promise.all(
				[...routers].map(async ([n, r]) => [n, await snapshot(r)]),
			),
		) as Record<string, Json>;

	const before = await snapshots();
	save("control-baseline.json", before);
	for (const [name, s] of Object.entries(before)) {
		const mode = s["/system/device-mode"] as { romon?: string };
		if (mode.romon !== "true" && mode.romon !== "yes")
			throw new Error(`${name}: device-mode does not allow RoMON`);
	}

	const writes: Json[] = [];
	for (const w of WRITES) {
		requireOwned(w.router, recordedMachines(), liveMachines());
		const body =
			w.path === "/user"
				? { ...w.body, password: labSecret(String(w.body["name"])) }
				: w.body;
		const record: Json = { router: w.router, command: commandText(w) };
		try {
			await routers.get(w.router)?.rest(w.method, w.path, body);
			record["accepted"] = true;
		} catch (e) {
			record["accepted"] = false;
			record["error"] = String(e);
		}
		writes.push(record);
		if (!record["accepted"]) break;
	}
	save("control-setup.json", { writes, after: await snapshots() });
	const spent = writes.filter((w) => w["accepted"]).length;
	console.log(`${spent}w of ${WRITES.length}w`);
	if (spent < WRITES.length) process.exit(1);
}
