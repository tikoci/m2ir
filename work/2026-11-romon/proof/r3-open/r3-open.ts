/**
 * The questions R3 left open. Three parts, each on routers without secrets:
 *
 *   bun r3-open.ts lists     which frame a router answers, per list arrangement
 *   bun r3-open.ts hello     does a router wait for a hello after a change?
 *   bun r3-open.ts counter   does the counter's gap on ether2 come from ether1?
 *
 * `lists` writes discovery frames of our own to the target's end of the link,
 * each from a new MAC, so no sequence of an earlier frame can refuse it.
 * It copies a hello of the agent, and routers without secrets send none, so on
 * a new lab another part has to run first.
 */
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { frameHmac, readAuth, seal } from "../../harness/auth.ts";
import {
	AddedRows,
	evidenceName,
	removeNewRows,
	withCleanup,
} from "../../harness/cleanup.ts";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "../../harness/lab-machines.ts";
import { explain } from "../../harness/lab-setup.ts";
import {
	agent,
	framesSince,
	from,
	type Machine,
	mac,
	macBytes,
	SECRETS,
	send,
	size,
	target,
	to,
	typeOf,
} from "../r3-secrets/lab-r3.ts";

type Json = Record<string, unknown>;
const PART = process.argv[2] ?? "";
const [DISCOVERY, ANSWER, HELLO] = [1, 2, 5];
const { S1, S2 } = SECRETS;
const save = (name: string, value: unknown) =>
	writeFileSync(
		join(import.meta.dir, name),
		`${JSON.stringify(value, null, "\t")}\n`,
	);
const rows: Json[] = [];
const report = (row: Json) => {
	rows.push(row);
	console.log(JSON.stringify(row));
};

// ── writes ──────────────────────────────────────────────────────────────
let writes = 0;
async function call(m: Machine, method: string, path: string, body?: Json) {
	requireOwned(m.name, recordedMachines(), liveMachines());
	const r = await m.rest.rest(method, path, body);
	writes++;
	return r;
}
const setGlobal = (m: Machine, secrets: string) =>
	call(m, "POST", "/tool/romon/set", { secrets });
const PORTS = "/tool/romon/port";
const added = new Map([
	[agent, new AddedRows()],
	[target, new AddedRows()],
]);
const addedTo = (m: Machine) => added.get(m) ?? new AddedRows();
interface Port {
	interface: string;
	forbid?: "yes";
	secrets?: string;
}
const addPort = (m: Machine, body: Port) =>
	addedTo(m).add(
		{
			interface: body.interface,
			forbid: body.forbid ? "true" : "false",
			secrets: body.secrets ?? "",
			cost: "100",
			disabled: "false",
		},
		() => call(m, "PUT", PORTS, { ...body }),
	);
async function removePort(m: Machine, id: string): Promise<void> {
	await call(m, "DELETE", `${PORTS}/${id}`);
	addedTo(m).removed(id);
}
const portIds = async (m: Machine) =>
	new Set(
		((await m.rest.rest("GET", PORTS)) as Json[]).map((r) => String(r[".id"])),
	);
const state = async (m: Machine) => {
	const romon = (await m.rest.rest("GET", "/tool/romon")) as Json;
	const ports = (await m.rest.rest("GET", "/tool/romon/port")) as Json[];
	const named = (x: unknown) => {
		if (typeof x !== "string") throw new Error("r3-open: no secret list");
		return x === ""
			? "none"
			: x
					.split(",")
					.map((v) => (v === S1 ? "S1" : v === S2 ? "S2" : v === "" ? "empty" : "?"))
					.join();
	};
	return {
		enabled: romon["enabled"],
		secrets: named(romon["secrets"]),
		ports: ports
			.filter((p) => p["dynamic"] !== "true")
			.map((p) => ({
				interface: p["interface"],
				forbid: p["forbid"],
				secrets: named(p["secrets"]),
			})),
	};
};
const discover = () =>
	agent.rest.rest("POST", "/tool/romon/discover", { duration: "1s" });

// ── lists ───────────────────────────────────────────────────────────────
async function lists(): Promise<void> {
	const offset0 = size(target);
	await discover();
	await Bun.sleep(200);
	const real = framesSince(target, offset0).find(
		(f) => typeOf(f) === DISCOVERY && from(f) === agent.nic,
	);
	if (!real) throw new Error("r3-open: no discovery to copy");
	const plainFrom = (ours: string) => {
		const b = Buffer.from(real.bytes);
		const old = macBytes(agent.nic);
		for (let i = b.indexOf(old); i >= 0; i = b.indexOf(old))
			macBytes(ours).copy(b, i);
		b[15] = 0;
		b.fill(0, 18, 42);
		return b;
	};
	/** Flag 0, then hashed: the digest fits the frame as it is sent. */
	const unflagged = (b: Buffer, n: bigint, secret: string) => {
		const c = Buffer.from(b);
		c.writeBigUInt64BE(n, 18);
		frameHmac(c, secret).copy(c, 26);
		return c;
	};
	const FRAMES: Array<[string, (b: Buffer) => Buffer]> = [
		["plain", (b) => b],
		["S1", (b) => seal(b, 1000n, S1)],
		["S2", (b) => seal(b, 1000n, S2)],
		["S1 digest, flag 0", (b) => unflagged(b, 1000n, S1)],
	];
	const heard = framesSince(target, 24).findLast(
		(f) => typeOf(f) === HELLO && from(f) === agent.nic,
	);
	if (!heard) throw new Error("r3-open: no hello of the agent to copy");
	const helloFrom = (ours: string, secret: string) => {
		const b = Buffer.from(heard.bytes);
		macBytes(ours).copy(b, 6);
		return seal(b, 1000n, secret);
	};
	const newMac = () => `02:99:${mac(randomBytes(4))}`;
	async function pass(): Promise<Record<string, string>> {
		const offset = size(target);
		const sent = FRAMES.map(([name, make]) => {
			const ours = newMac();
			return { name, ours, frame: make(plainFrom(ours)) };
		});
		send(
			target,
			sent.map((s) => s.frame),
		);
		await Bun.sleep(700);
		const seen = framesSince(target, offset);
		return Object.fromEntries(
			sent.map(({ name, ours, frame }) => {
				if (!seen.some((f) => frame.equals(Buffer.from(f.bytes))))
					throw new Error(`r3-open: ${name} did not arrive`);
				const back = seen.filter((f) => to(f) === ours);
				return [
					name,
					back
						.map((f) => `type ${typeOf(f)} ${readAuth(f.bytes, SECRETS).key}`)
						.join() || "-",
				];
			}),
		);
	}
	async function round(arrangement: string): Promise<void> {
		// Longer than a hello period, so hellos of the agent have come if it sends any.
		await Bun.sleep(6500);
		const answers: Json = { "no hello of ours": await pass() };
		for (const [name, secret] of [["S1", S1], ["S2", S2]] as const) {
			send(target, [helloFrom(newMac(), secret)]);
			await Bun.sleep(100);
			answers[`after a hello hashed with ${name}`] = await pass();
		}
		report({ arrangement, target: await state(target), answers });
	}
	await round("no secrets");
	await setGlobal(target, S1);
	await round("global S1");
	await setGlobal(target, `${S1},${S2}`);
	await round("global S1,S2");
	await setGlobal(target, `"",${S1}`);
	await round('global "",S1');
	await setGlobal(target, `${S1},""`);
	await round('global S1,""');
	await setGlobal(target, S1);
	const id = await addPort(target, { interface: "ether2", secrets: S2 });
	await round("global S1, port S2");
	await setGlobal(target, "");
	await round("global none, port S2");
	await removePort(target, id);
	await setGlobal(target, S1);
	await addPort(target, { interface: "ether2" });
	await round("global S1, port without a list");
	await setGlobal(agent, S1);
	await round("global S1, port without a list, agent S1");
}

// ── hello ───────────────────────────────────────────────────────────────
async function hello(): Promise<void> {
	// The later router hears the other's hello under the new secret at once; the
	// earlier one got it too soon and waits for the next. A fixed wait after a
	// change would not care about the order.
	const rounds = [
		{ name: "target first", order: [target, agent], secret: S1, key: "S1" },
		{ name: "agent first", order: [agent, target], secret: S2, key: "S2" },
		{ name: "target first", order: [target, agent], secret: S1, key: "S1" },
		{ name: "agent first", order: [agent, target], secret: S2, key: "S2" },
	];
	// The capture's clock is not the host's. Its lead, from a discovery started
	// at a known time; too high by the time that request took to act.
	const from0 = size(agent);
	const asked0 = Date.now();
	await discover();
	const probe = framesSince(agent, from0).find(
		(f) => typeOf(f) === DISCOVERY && from(f) === agent.nic,
	);
	if (!probe) throw new Error("r3-open: no discovery to set the clock by");
	const lead = probe.t * 1000 - asked0;
	report({ "capture clock lead ms": Math.round(lead) });
	for (const { name, order, secret, key } of rounds) {
		const offset = size(agent);
		const t0 = Date.now();
		const setAt: Record<string, number> = {};
		for (const [i, m] of order.entries()) {
			if (i > 0) await Bun.sleep(1000);
			await setGlobal(m, secret);
			setAt[m === agent ? "agent" : "target"] = Date.now() - t0;
		}
		await agent.rest.rest("POST", "/tool/romon/discover", { duration: "8s" });
		const seen = framesSince(agent, offset).map((f) => ({
			ms: Math.round(f.t * 1000 - lead - t0),
			who: from(f) === agent.nic ? "agent" : "target",
			type: typeOf(f),
			key: readAuth(f.bytes, SECRETS).key,
		}));
		const first = (who: string, type: number) =>
			seen.find((f) => f.who === who && f.type === type && f.key === key)?.ms ??
			null;
		const asked = seen.filter(
			(f) => f.who === "agent" && f.type === DISCOVERY && f.key === key,
		);
		const answered = first("target", ANSWER);
		// In capture order: a request and the answer can share a millisecond.
		const answerAt = seen.findIndex(
			(f) => f.who === "target" && f.type === ANSWER && f.key === key,
		);
		const until = answerAt < 0 ? seen : seen.slice(0, answerAt);
		report({
			round: name,
			"set at ms": setAt,
			"first request with the new secret": asked[0]?.ms ?? null,
			"requests before the first answer": until.filter((f) =>
				asked.includes(f),
			).length,
			"first answer": answered,
			"first hello of the agent": first("agent", HELLO),
			"first hello of the target": first("target", HELLO),
			timeline: seen
				.slice(0, 24)
				.map((f) => `${f.ms} ${f.who} type ${f.type} ${f.key}`),
		});
	}
}

// ── counter ─────────────────────────────────────────────────────────────
async function counter(): Promise<void> {
	await setGlobal(agent, S1);
	await setGlobal(target, S1);
	// Nothing but hellos, one per port every 5 s.
	const steps = async (label: string) => {
		await Bun.sleep(1000);
		const offset = size(agent);
		await Bun.sleep(26_000);
		const own = framesSince(agent, offset).filter((f) => from(f) === agent.nic);
		const list = own.map((f) => ({
			type: typeOf(f),
			n: readAuth(f.bytes, SECRETS).sequence,
		}));
		// An open link sends frames of its own on ether2, and so does a discovery.
		const others = new Set(list.map((x) => x.type).filter((t) => t !== HELLO));
		if (others.size > 0)
			throw new Error(
				`r3-open: the agent sent type ${[...others].join(" and ")} besides hellos; run counter on a new lab`,
			);
		report({
			label,
			frames: list.map((x) => `type ${x.type} ${x.n}`),
			steps: list.slice(1).map((x, i) => Number(x.n - (list[i]?.n ?? 0n))),
		});
	};
	await steps("RoMON on both ports");
	const id = await addPort(agent, { interface: "ether1", forbid: "yes" });
	await steps("ether1 forbidden");
	await removePort(agent, id);
	await steps("both ports again");
}

const PARTS: Record<string, () => Promise<void>> = { lists, hello, counter };
const part = PARTS[PART];
if (!part) throw new Error("usage: r3-open.ts lists|hello|counter");
const explained = [
	"/tool/romon/set secrets=PLACEHOLDER",
	"/tool/romon/port/add interface=ether2 secrets=PLACEHOLDER",
	"/tool/romon/port/add interface=ether1 forbid=yes",
].map(explain);
save(`explain-${PART}.json`, explained);
if (explained.some((e) => e["ok"] !== true || e["verdict"] !== "pass"))
	throw new Error(`centrs rejected a command; see explain-${PART}.json`);
const before = { agent: await state(agent), target: await state(target) };
for (const s of Object.values(before))
	if (s.secrets !== "none" || s.ports.some((p) => p.secrets !== "none"))
		throw new Error("r3-open: secrets are set already");
const knownPorts = new Map([
	[agent, await portIds(agent)],
	[target, await portIds(target)],
]);
const removePorts = (m: Machine) => () =>
	removeNewRows(
		{
			// `call` counts each removal, also when a later one fails.
			rest: (method, path) =>
				method === "GET" ? m.rest.rest(method, path) : call(m, method, path),
		},
		PORTS,
		knownPorts.get(m) ?? new Set(),
		addedTo(m).ours,
	);

await withCleanup(part, [
	removePorts(agent),
	removePorts(target),
	() => setGlobal(agent, ""),
	() => setGlobal(target, ""),
	async (failure) => {
		const states = await Promise.allSettled([state(agent), state(target)]);
		const after = Object.fromEntries(
			states.map((x, i) => [
				["agent", "target"][i] ?? "",
				x.status === "fulfilled" ? x.value : { unread: String(x.reason) },
			]),
		);
		const restored = JSON.stringify(before) === JSON.stringify(after);
		save(evidenceName(`control-${PART}.json`, failure ?? !restored), {
			rows,
			before,
			after,
			restored,
			writes,
			...(failure ? { failure: String(failure) } : {}),
		});
		if (!restored) throw new Error("r3-open: not restored");
	},
]);
console.log(`${writes}w, restored`);
