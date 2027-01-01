// cspell:ignore NOSSH NOROMON keyscan nokey
/**
 * S1: /tool/romon/ssh, the SSH client on a RoMON agent (#26). One part per run:
 *
 *   bun s1.ts transports  what each way to the agent gives
 *   bun s1.ts login       host key questions, passwords and keys
 *   bun s1.ts refused     right logins after a wrong password, 3 minutes
 *   bun s1.ts command     command= and output-to-file=
 *   bun s1.ts failures    every failure of #26, with its time
 *   bun s1.ts secrets     two different RoMON secrets, and one side only
 *   bun s1.ts lost        the overlay path goes away during a session
 *   bun s1.ts ends        what is left on each router after each end
 *   bun s1.ts stream      port 3 on the overlay
 *
 * One at a time: they share the agent's one trusted key and the link. Lab
 * passwords are typed at the SSH client's `password:` only, never at a
 * password change (console.ts).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { liveMachines } from "../../harness/lab-machines.ts";
import { LAB_DIR, labSecret } from "../../harness/lab-secrets.ts";
import {
	add,
	agent,
	change,
	type Json,
	type Machine,
	mustOpen,
	now,
	onRestore,
	open,
	type Part,
	runPart,
	sessions,
	spent,
	target,
	waitFor,
	write,
} from "../../harness/leg.ts";
import {
	clean,
	countBy,
	type Dialog,
	dataSince,
	dialog,
	labKeys,
	mark,
	nativeApi,
	type Step,
	sshExec,
	sshPassword,
	streamFrames,
	upload,
} from "./console.ts";

type Report = (row: Json) => void;
const name = process.argv[2] ?? "";
const ME = `s1-${name}`;
/** The target's users: one with the agent's public key, one without a key. */
const [KEY, PASS] = [`${ME}-key`, `${ME}-pass`];
const SSH = 3;
const UNKNOWN = "02:00:00:00:00:99";
const RUN = Date.now().toString(36);
const dialogs: Dialog[] = [];
async function console_(user = ME, kind: "winbox" | "ssh" = "winbox") {
	const d = await dialog(user, kind);
	dialogs.push(d);
	return d;
}

// ── setting up ──────────────────────────────────────────────────────────
const put = async (m: Machine, path: string, body: Json) => {
	await m.rest.rest("PUT", path, body);
	spent.writes++;
};
/** Remove every row of `path` that `ours` tells, in restore(). */
const removeLater = (
	m: Machine,
	path: string,
	ours: (r: Record<string, string>) => boolean,
) =>
	onRestore(async () => {
		for (const r of (await m.rows(path)).filter(ours))
			await write(m, "DELETE", `${path}/${r[".id"]}`);
	});
const userOf = (user: string) => (r: Record<string, string>) =>
	r["user"] === user;
const addUser = (m: Machine, user: string, group = "full", more: Json = {}) =>
	add(m, "/user", { name: user, group, password: labSecret(user), ...more });

/** A user of the agent, for our ssh client by key, with or without a key of its own. */
async function agentUser(user = ME, withKey = true, group = "full") {
	const keys = labKeys();
	await addUser(agent, user, group);
	removeLater(agent, "/user/ssh-keys", userOf(user));
	await put(agent, "/user/ssh-keys", { user, key: keys.hostPublic });
	if (!withKey) return;
	removeLater(agent, "/user/ssh-keys/private", userOf(user));
	const file = `${user}.pem`;
	removeLater(agent, "/file", (r) => r["name"] === file);
	upload(user, keys.agentFile, file);
	spent.writes++;
	await write(agent, "POST", "/user/ssh-keys/private/import", {
		user,
		"private-key-file": file,
	});
}
async function targetKey(user = KEY, group = "full", more: Json = {}) {
	await addUser(target, user, group, more);
	removeLater(target, "/user/ssh-keys", userOf(user));
	await put(target, "/user/ssh-keys", { user, key: labKeys().agentPublic });
}
const known = () => agent.rows("/ip/ssh/known-hosts");
async function forget(): Promise<void> {
	for (const r of await known())
		await write(agent, "DELETE", `/ip/ssh/known-hosts/${r[".id"]}`);
}
const targetPorts = () =>
	(
		liveMachines().find((x) => x.name === target.name) as unknown as {
			ports: { ssh: { host: number } };
		}
	).ports;
/** Trust the target's host key on the agent, as a script would. */
async function trust(): Promise<void> {
	const r = Bun.spawnSync(
		["ssh-keyscan", "-p", String(targetPorts().ssh.host), "-t", "ed25519", "127.0.0.1"],
		{ stderr: "ignore" },
	);
	const line = r.stdout
		.toString()
		.split("\n")
		.find((l) => l && !l.startsWith("#"));
	const key = line?.split(" ").slice(1).join(" ");
	if (!key) throw new Error("s1: no host key from the target");
	await forget();
	await put(agent, "/ip/ssh/known-hosts", { host: "::", key });
}
async function everything(): Promise<void> {
	await agentUser();
	await targetKey();
	await addUser(target, PASS);
	await trust();
}
const targetId = async () =>
	((await target.rest.rest("GET", "/tool/romon")) as Record<string, string>)[
		"current-id"
	] ?? "";
const relay = async (args: string, id?: string) =>
	`/tool/romon/ssh address=${id ?? (await targetId())} ${args}`;

/** Rows of this part in /user/active, as `via` and who is behind it. */
async function active(m: Machine): Promise<string[]> {
	return (await m.rows("/user/active"))
		.filter((r) => r["name"]?.startsWith(ME))
		.map((r) => `${r["name"]} ${r["via"]}${r["by-romon"] ? " by-romon" : ""}`)
		.sort();
}
const both = async () => ({
	agent: await active(agent),
	target: await active(target),
});
const logId = (r?: Record<string, string>) =>
	Number.parseInt((r?.[".id"] ?? "*0").slice(1), 16);
/** Log lines with `text` after the line `since`, without their time. */
const logged = async (m: Machine, text: string, since: number) =>
	(await m.rows("/log"))
		.filter((r) => logId(r) > since && r["message"]?.includes(text))
		.map((r) => clean(`${r["topics"]}: ${r["message"]}`));
const lastLog = async (m: Machine) => logId((await m.rows("/log")).at(-1));

const take = (d: Dialog): Step[] => d.steps.splice(0);

// ── transports ──────────────────────────────────────────────────────────
async function transports(report: Report): Promise<void> {
	await everything();
	const id = await targetId();
	const rest = async (path: string, body: Json) => {
		const t0 = performance.now();
		let answer: unknown;
		try {
			answer = await agent.rest.rest("POST", path, body);
		} catch (e) {
			answer = clean(String(e));
		}
		return { ms: Math.round(performance.now() - t0), answer };
	};
	const on: Record<string, (args: Json, line: string) => Promise<unknown>> = {
		REST: (args) => rest("/tool/romon/ssh", { address: id, ...args }),
		"REST /execute": (_, line) =>
			rest("/execute", { script: line, "as-string": "" }),
		"native API": (args) =>
			nativeApi(ME, [
				"/tool/romon/ssh",
				...Object.entries({ address: id, ...args }).map(([k, v]) => `=${k}=${v}`),
			]),
		"SSH exec": (_, line) => sshExec(ME, line),
	};
	const kinds = { key: KEY, password: PASS };
	for (const [login, user] of Object.entries(kinds))
		for (const command of [":put hello", null]) {
			const args = { user, ...(command ? { command } : {}) };
			const line = await relay(
				`user=${user}${command ? ` command="${command}"` : ""}`,
			);
			for (const [transport, run] of Object.entries(on)) {
				const since = mark();
				const answer = await run(args, line);
				await Bun.sleep(150);
				report({
					transport,
					login,
					command,
					answer,
					"frames on port 3": dataSince(since, SSH).length,
				});
			}
			for (const kind of ["winbox", "ssh"] as const) {
				const d = await console_(ME, kind);
				if ((await d.line(line)) === "password") await d.password(user);
				await d.leave();
				report({
					transport: kind === "winbox" ? "WinBox terminal" : "SSH with a pty",
					login,
					command,
					steps: take(d),
				});
				await d.c.close();
			}
		}
}

// ── login ───────────────────────────────────────────────────────────────
async function login(report: Report): Promise<void> {
	const NOKEY = `${ME}-nokey`;
	await agentUser();
	await agentUser(NOKEY, false);
	await targetKey();
	await addUser(target, PASS);
	removeLater(agent, "/ip/ssh/known-hosts", () => true);
	const say = await relay(`user=${PASS}`);
	const d = await console_();
	const trusted = async () => (await known()).map((r) => r["host"]);
	const done = async (case_: string, more: Json = {}) => {
		await d.leave();
		report({ case: case_, steps: take(d), ...more, trusted: await trusted() });
	};

	await d.line(say);
	await d.line("n");
	await done("a new host key, answered n");
	await d.line(say);
	await d.type("\x03", 4000, "Ctrl-C");
	await done("a new host key, Ctrl-C");
	await d.line(say);
	await d.line("y");
	await d.password(PASS);
	await done("a new host key, answered y, the right password");

	await addUser(target, ME);
	await d.line(await relay(""));
	if (d.at === "password") await d.password(ME);
	const as = await active(target);
	await done("no user= at all", { "logged in on the target": as });

	await d.line(say);
	for (let i = 0; i < 8 && d.at === "password"; i++)
		await d.type(`wrong-${i}\r`, 12_000);
	await done("wrong passwords until it ends");
	await recover(d);
	await d.line(say);
	await d.type("wrong\r", 12_000);
	if (d.at === "password") await d.password(PASS, 12_000);
	await done("a wrong password, then the right one");
	await recover(d);
	await d.line(say);
	await d.type("wrong\r", 12_000);
	await Bun.sleep(5000);
	if (d.at === "password") await d.password(PASS, 12_000);
	await done("a wrong password, 5 s, then the right one");
	await recover(d);
	await d.line(say);
	await d.type("\x03", 4000, "Ctrl-C");
	await done("Ctrl-C at the password");
	await d.line(await relay(`user=${ME}-nobody`));
	await d.type("wrong\r", 12_000);
	await done("a user the target does not have");
	await recover(d);

	await d.line(await relay(`user=${KEY}`));
	await done("a key on both sides");
	const other = await console_(NOKEY);
	await other.line(await relay(`user=${KEY}`));
	if (other.at === "password") await other.password(KEY, 12_000);
	await other.leave();
	report({
		case: "a key on the target only, and the right password",
		steps: take(other),
	});
	await other.c.close();
	await change(
		target,
		"/ip/ssh/set",
		{ "password-authentication": "no" },
		{ "password-authentication": "yes-if-no-key" },
	);
	await d.line(say);
	if (d.at === "password") await d.password(PASS, 12_000);
	await done("password-authentication=no on the target, a user without a key");
	await write(target, "POST", "/ip/ssh/set", {
		"password-authentication": "yes-if-no-key",
	});
	// Another router behind the same trusted entry looks just like this.
	await write(target, "POST", "/ip/ssh/regenerate-host-key", {});
	await Bun.sleep(1500);
	const first = (await known())[0]?.["fingerprint"];
	await d.line(await relay(`user=${KEY}`));
	await d.line("n");
	const kept = (await known())[0]?.["fingerprint"] === first;
	await done("another host key, answered n", { "entry kept": kept });
	await d.line(await relay(`user=${KEY}`));
	await d.line("y");
	const changed = (await known())[0]?.["fingerprint"] !== first;
	await done("another host key, answered y", { "entry replaced": changed });
	await d.line(await relay(`user=${KEY}`));
	await done("once more after that");

	for (const [label, on, off] of [
		[
			"known-hosts-validation=no",
			{ "known-hosts-validation": "no" },
			{ "known-hosts-validation": "yes" },
		],
		[
			"known-hosts-trusted-subnets=::/0",
			{ "known-hosts-trusted-subnets": "::/0" },
			{ "known-hosts-trusted-subnets": "" },
		],
	] as const) {
		await forget();
		await change(agent, "/ip/ssh/set", on, off);
		await d.line(await relay(`user=${KEY}`));
		await done(`${label}, a new host key`);
		await write(agent, "POST", "/ip/ssh/set", off);
	}
}

/** After a refused password wait until the right one works; see `refused`. */
async function recover(d: Dialog): Promise<void> {
	const line = await relay(`user=${PASS} command=":put in"`);
	for (let i = 0; i < 10; i++) {
		await Bun.sleep(i === 0 ? 1000 : 8000);
		await d.line(line);
		if (d.at === "password") await d.password(PASS);
		const ok = /(?:^|\n)in\n/.test(take(d).at(-1)?.text ?? "");
		await d.leave();
		take(d);
		if (ok) return;
	}
	throw new Error("s1: no login long after a refused one");
}

// ── refused ─────────────────────────────────────────────────────────────
/**
 * Wrong passwords, each on a connection of its own, through RoMON or over TCP
 * to the target's own SSH service. Then, until the password works again, the
 * other logins of the target: REST by another user, a key, another user.
 */
async function refused(report: Report): Promise<void> {
	await everything();
	const OTHER = `${ME}-other`;
	await addUser(target, OTHER);
	const d = await console_();
	const port = targetPorts().ssh.host;
	const romon = async (user: string, password?: string) => {
		await d.line(await relay(`user=${user} command=":put in"`));
		if (d.at === "password")
			if (password) await d.type(`${password}\r`);
			else await d.password(user);
		const ok = /(?:^|\n)in\n/.test(take(d).at(-1)?.text ?? "");
		await d.leave();
		take(d);
		return ok;
	};
	const rest = () =>
		target.rest.rest("GET", "/system/identity").then(
			() => "ok",
			(e) => String(e).match(/"detail":"([^"]*)"/)?.[1] ?? String(e),
		);
	const free = async () => {
		for (let i = 0; i < 12; i++) {
			if ((await rest()) === "ok" && (await romon(PASS))) return;
			await Bun.sleep(8000);
		}
		throw new Error("s1: the target takes no password any more");
	};
	const CASES: Array<["RoMON" | "TCP", number]> = [
		["RoMON", 1],
		["RoMON", 3],
		["RoMON", 6],
		["TCP", 6],
	];
	for (const [through, wrong] of CASES) {
		await free();
		const log = await lastLog(target);
		const t0 = now();
		for (let i = 0; i < wrong; i++)
			if (
				through === "TCP"
					? await sshPassword(PASS, "wrong", ":put in", port)
					: await romon(PASS, "wrong")
			)
				throw new Error("s1: a wrong password worked");
		const t1 = now();
		const then: Json[] = [];
		for (let i = 0; i < 8 && then.at(-1)?.["password"] !== true; i++) {
			if (i > 0) await Bun.sleep(i < 4 ? 1000 : 5000);
			then.push({
				"after, ms": now() - t1,
				REST: await rest(),
				key: await romon(KEY),
				"another user": await romon(OTHER),
				password: await romon(PASS),
			});
		}
		await free();
		report({
			"wrong passwords": wrong,
			through,
			"sent within, ms": t1 - t0,
			then,
			"failures logged": (await logged(target, "login failure", log)).length,
		});
	}
}

// ── command ─────────────────────────────────────────────────────────────
async function command(report: Report): Promise<void> {
	await everything();
	const d = await console_();
	const FILE = `${ME}-out.txt`;
	removeLater(agent, "/file", (r) => r["name"]?.startsWith(ME) ?? false);
	const run = async (case_: string, line: string, maxMs = 12_000) => {
		await d.line(line, maxMs);
		if (d.at === "trust") await d.line("y");
		await d.leave();
		const file = (await agent.rows("/file")).find((r) =>
			r["name"]?.startsWith(FILE),
		);
		report({
			case: case_,
			steps: take(d),
			...(file ? { file: { name: file["name"], contents: file["contents"] } } : {}),
		});
		if (file) await write(agent, "DELETE", `/file/${file[".id"]}`);
	};
	const by = (text: string, more = "") =>
		relay(`user=${KEY} command="${text}"${more}`);
	await run("output", await by(":put hello"));
	await run("no output", await by(":local a 1"));
	await run("print", await by("/system/identity/print"));
	await run("an error of the command", await by(":error oops"));
	await run("an unknown command", await by("/no/such/menu"));
	await run("two commands", await by(":put one; :put two"));
	await run("2 s without output", await by(":delay 2s; :put late"));
	await run("300 lines", await by(":for i from=1 to=300 do={:put \\$i}"));
	await run("output-to-file", await by(":put hello", ` output-to-file=${FILE}`));
	await run(
		"output-to-file of an error",
		await by(":error oops", ` output-to-file=${FILE}`),
	);
	await run("output-to-file without command", `${await relay(`user=${KEY}`)} output-to-file=${FILE}`);
	await run(
		"the value of the command",
		`:put "<$[${await by(":put hello")}]>"`,
	);
	await run(
		"an error of the command, on-error",
		`:do {${await by(":error oops")}} on-error={:put "on-error ran"}`,
	);
	await run(
		"an unknown id, on-error",
		`:do {${await relay(`user=${KEY} command=":put hello"`, UNKNOWN)}} on-error={:put "on-error ran"}`,
		20_000,
	);
	await run(
		"with the password",
		await relay(`user=${PASS} command=":put hello"`),
	);
	await d.line(await relay(`user=${PASS} command=":put hello"`));
	await d.password(PASS);
	await d.leave();
	report({ case: "with the password, given", steps: take(d) });
}

// ── failures ────────────────────────────────────────────────────────────
async function failures(report: Report): Promise<void> {
	await everything();
	const d = await console_();
	const run = async (
		case_: string,
		line: string,
		user = KEY,
		dialog_ = d,
	): Promise<void> => {
		const [since, log] = [mark(), await lastLog(target)];
		await dialog_.line(line, 30_000);
		if (dialog_.at === "password") await dialog_.password(user, 12_000);
		await Bun.sleep(200);
		await dialog_.leave();
		report({
			case: case_,
			steps: take(dialog_),
			"port 3": countBy(dataSince(since, SSH)),
			"target's log": await logged(target, user, log),
		});
	};
	const line = await relay(`user=${KEY}`);
	/** `on` for one case; the values the router had are put back at once. */
	const under = async (
		case_: string,
		m: Machine,
		path: string,
		on: Json,
		off: Json,
	) => {
		await change(m, path, on, off);
		try {
			await run(case_, line);
		} finally {
			await write(m, "POST", path, off);
		}
		// Both routers must see each other again, or the next case is mixed.
		await waitFor(async () => (await ping()) > 0, 20_000, 300);
	};
	await run("none", line);
	await run("an id nobody has", await relay(`user=${KEY}`, UNKNOWN));
	await run("the agent's own id", await relay(`user=${KEY}`, await agentId()));
	const romon = "/tool/romon/set";
	const [yes, no] = [{ enabled: "yes" }, { enabled: "no" }];
	await under("RoMON off on the agent", agent, romon, no, yes);
	await under("RoMON off on the target", target, romon, no, yes);
	const secret = { secrets: labSecret("romon-1") };
	await under("a secret on the agent only", agent, romon, secret, { secrets: "" });
	await under(
		"the link down",
		target,
		"/interface/set",
		{ numbers: "ether2", disabled: "yes" },
		{ numbers: "ether2", disabled: "no" },
	);
	const service = (disabled: string) => ({ numbers: "ssh", disabled });
	await under(
		"/ip/service ssh disabled on the target",
		target,
		"/ip/service/set",
		service("yes"),
		service("no"),
	);
	const NOSSH = `${ME}-nossh`;
	await targetKey(NOSSH, "lab-nossh");
	await run("a target user without ssh, by key", await relay(`user=${NOSSH}`), NOSSH);
	const NOSSH2 = `${ME}-nossh2`;
	await addUser(target, NOSSH2, "lab-nossh");
	await run("the same by password", await relay(`user=${NOSSH2}`), NOSSH2);
	const FAR = `${ME}-far`;
	await targetKey(FAR, "full", { address: "192.0.2.1/32" });
	await run("a target user with address=192.0.2.1", await relay(`user=${FAR}`), FAR);
	const NOROMON = `${ME}-noromon`;
	await agentUser(NOROMON, true, "lab-noromon");
	const n = await console_(NOROMON);
	await run("an agent user without romon", line, KEY, n);
	await n.c.close();
	await run("none, again", line);
}

// ── secrets ─────────────────────────────────────────────────────────────
/** The cell of #26 that `failures` had with a secret on the agent only. */
async function secrets(report: Report): Promise<void> {
	await everything();
	const d = await console_();
	const line = await relay(`user=${KEY}`);
	const romon = "/tool/romon/set";
	const [one, two] = [labSecret("romon-s1"), labSecret("romon-s2")];
	const CASES: Array<[string, string, string]> = [
		["none", "", ""],
		["a secret on the target only", "", one],
		["two different secrets", one, two],
		["a secret on the agent only", one, ""],
		["the same secret on both", one, one],
		["none, again", "", ""],
	];
	for (const m of [agent, target])
		onRestore(() => write(m, "POST", romon, { secrets: "" }));
	for (const [case_, a, t] of CASES) {
		await write(agent, "POST", romon, { secrets: a });
		await write(target, "POST", romon, { secrets: t });
		// Two hello periods, so that no port waits for a first hello.
		await Bun.sleep(11_000);
		const answered = (await ping()) > 0;
		const [since, log] = [mark(), await lastLog(target)];
		await d.line(line, 30_000);
		await Bun.sleep(200);
		await d.leave();
		report({
			case: case_,
			"a ping was answered": answered,
			steps: take(d),
			"port 3": countBy(dataSince(since, SSH)),
			"target's log": await logged(target, KEY, log),
		});
	}
}
const agentId = async () =>
	((await agent.rest.rest("GET", "/tool/romon")) as Record<string, string>)[
		"current-id"
	] ?? "";
/** Answers to one RoMON ping of the target. */
async function ping(): Promise<number> {
	const rows = (await agent.rest.rest("POST", "/tool/romon/ping", {
		id: await targetId(),
		count: "1",
	})) as Record<string, string>[];
	return Number(rows.at(-1)?.["received"] ?? 0);
}

// ── lost ────────────────────────────────────────────────────────────────
async function lost(report: Report): Promise<void> {
	await everything();
	const link = (disabled: string) => ({ numbers: "ether2", disabled });
	const cases = {
		"a key typed after it": "x",
		"a command that prints every 200 ms":
			":for i from=1 to=300 do={:put $i; :delay 200ms}\r",
		"nothing typed or printed": "",
	};
	for (const [case_, input] of Object.entries(cases)) {
		const d = await console_();
		if ((await d.line(await relay(`user=${KEY}`))) !== "target")
			throw new Error("s1: not on the target");
		take(d);
		const since = mark();
		const running = input.endsWith("\r");
		if (running) await d.type(input, 1500);
		await change(target, "/interface/set", link("yes"), link("no"));
		const t0 = now();
		if (!running && input) await d.type(input, 60_000);
		else await d.settle("the link went down", 60_000, "agent");
		const heard = now() - t0;
		const rows = await both();
		let gone: number | null = null;
		const left = await waitFor(
			async () => (await active(target)).length === 0,
			Math.max(5000, 60_000 - heard),
			200,
		);
		if (left) gone = now() - t0;
		await write(target, "POST", "/interface/set", link("no"));
		report({
			case: case_,
			steps: take(d).map((s) => ({ ...s, text: s.text.slice(-200) })),
			"rows then": rows,
			"row gone from the target after, ms": gone,
			"port 3": countBy(dataSince(since, SSH)),
		});
		await d.leave();
		await d.c.close();
		await waitFor(async () => (await ping()) > 0, 20_000, 300);
	}
}

// ── ends ────────────────────────────────────────────────────────────────
async function ends(report: Report): Promise<void> {
	await everything();
	const removeRow = async (m: Machine, user: string, via: string) => {
		for (const r of await m.rows("/user/active"))
			if (r["name"] === user && r["via"] === via)
				// A session's row takes the row of its terminal along.
				await write(m, "DELETE", `/user/active/${r[".id"]}`).catch((e) => {
					if (!String(e).includes(": 404 ")) throw e;
				});
	};
	const ways: Record<string, (d: Dialog) => Promise<unknown>> = {
		"/quit on the target": (d) => d.line("/quit"),
		"Ctrl-D on the target": (d) => d.type("\x04", 4000, "Ctrl-D"),
		"its row removed on the target": async (d) => {
			await removeRow(target, KEY, "ssh");
			await d.settle("row removed", 8000);
		},
		"the console on the agent closed": (d) => d.c.close(),
		"the agent's row of the console removed": async (d) => {
			await removeRow(agent, ME, d.c.kind === "ssh" ? "ssh" : "winbox");
			await d.settle("row removed", 4000).catch(() => {});
		},
	};
	for (const kind of ["winbox", "ssh"] as const)
		for (const [way, end] of Object.entries(ways))
			for (const running of [false, true]) {
				// A command that is running takes no /quit.
				if (running && /quit|Ctrl-D/.test(way)) continue;
				const d = await console_(ME, kind);
				if ((await d.line(await relay(`user=${KEY}`))) !== "target")
					throw new Error("s1: not on the target");
				const during = await both();
				const [since, log] = [mark(), await lastLog(target)];
				const note = `${RUN}-${kind}-${way.length}`;
				if (running) await d.type(`:delay 4s; /log/info ${note}\r`, 700, "4 s wait");
				take(d);
				const t0 = now();
				await end(d);
				const gone = (await waitFor(
					async () => (await active(target)).length === 0,
					12_000,
					50,
				))
					? now() - t0
					: null;
				const segments = dataSince(since, SSH);
				if (running) await Bun.sleep(Math.max(0, 5500 - (now() - t0)));
				report({
					console: kind,
					way,
					"a command running": running,
					during,
					steps: take(d),
					"row gone from the target after, ms": gone,
					after: await both(),
					...(running
						? {
								"the command went on": (await logged(target, note, log)).some((l) =>
									l.startsWith("script,info"),
								),
							}
						: {}),
					"first close from": segments.find((s) => s.type === "close")?.from ?? null,
				});
				if (d.at === "agent" || d.at === "target") await d.leave();
				await d.c.close();
				await endRelays();
			}
	// The other relay, for the comparison: one read and one terminal.
	const s = await open("relay", agent, ME);
	const before = await both();
	await mustOpen(s, "a link", KEY);
	report({
		console: null,
		way: "the WinBox relay, one link open",
		"before the link": before,
		during: await both(),
	});
}
async function endRelays(): Promise<void> {
	for (const r of await target.rows("/user/active"))
		if (r["name"]?.startsWith(ME) && r["by-romon"] !== undefined)
			await write(target, "DELETE", `/user/active/${r[".id"]}`);
}

// ── stream ──────────────────────────────────────────────────────────────
async function stream(report: Report): Promise<void> {
	await everything();
	/** Of the first case only. */
	let frames: string[] | undefined;
	const d = await console_();
	const run = async (case_: string, line: string, more?: () => Promise<unknown>) => {
		const since = mark();
		await d.line(line, 20_000);
		await more?.();
		await d.leave();
		await Bun.sleep(300);
		const [first] = take(d);
		const printed = (first?.text ?? "").match(/^\d+$/gm)?.map(Number) ?? [];
		const all = dataSince(since, SSH);
		frames ??= streamFrames(since, SSH);
		const text = (hex: string) => {
			const s = Buffer.from(hex, "hex").toString("latin1");
			return s.match(/^SSH-[^\r\n]*/)?.[0];
		};
		report({
			case: case_,
			...(printed.length > 0
				? {
						"lines received": printed.length,
						"those are 1, 2, 3 and so on": printed.every((n, i) => n === i + 1),
						"back at the agent after, ms": first?.ms,
					}
				: {}),
			counts: countBy(all),
			"most bytes in a segment": Math.max(...all.map((s) => s.bytes)),
			segments: all.slice(0, 14).map(({ payload, ...s }) => ({
				...s,
				...(text(payload) ? { payload: text(payload) } : {}),
			})),
			last: all.slice(-8).map(({ payload: _, ...s }) => s),
		});
	};
	const by = (text: string) => relay(`user=${KEY} command="${text}"`);
	await run("command=, one line", await by(":put hello"));
	await run("a console, /quit", await relay(`user=${KEY}`));
	const lines = (n: number) => by(`:for i from=1 to=${n} do={:put \\$i}`);
	for (const n of [300, 1000, 1000, 3000, 3000, 3000])
		await run(`command=, ${n} lines`, await lines(n));
	await run("a console, quiet for 25 s", await relay(`user=${KEY}`), () =>
		Bun.sleep(25_000),
	);
	writeFileSync(
		join(import.meta.dir, "step-s1-stream.jsonl"),
		`${frames?.join("\n")}\n`,
	);
}

// ── running ─────────────────────────────────────────────────────────────
const RELAY = `/tool/romon/ssh address=${UNKNOWN} user=x command=":put hello"`;
const PARTS: Record<string, Pick<Part, "body" | "commands">> = {
	transports: { body: transports, commands: [] },
	login: {
		body: login,
		commands: [
			"/ip/ssh/set password-authentication=no",
			"/ip/ssh/set known-hosts-validation=no",
			"/ip/ssh/set known-hosts-trusted-subnets=::/0",
			"/ip/ssh/regenerate-host-key",
		],
	},
	refused: { body: refused, commands: [] },
	command: { body: command, commands: [`${RELAY} output-to-file=x.txt`] },
	failures: {
		body: failures,
		commands: [
			"/tool/romon/set enabled=no",
			"/tool/romon/set secrets=PLACEHOLDER",
			"/interface/set numbers=ether2 disabled=yes",
			"/ip/service/set numbers=ssh disabled=yes",
		],
	},
	secrets: {
		body: secrets,
		commands: ["/tool/romon/set secrets=PLACEHOLDER"],
	},
	lost: {
		body: lost,
		commands: ["/interface/set numbers=ether2 disabled=yes"],
	},
	ends: { body: ends, commands: ["/user/active/remove numbers=*10"] },
	stream: { body: stream, commands: [] },
};
const part = PARTS[name];
if (!part) throw new Error(`usage: s1.ts ${Object.keys(PARTS).join("|")}`);

async function snapshot(): Promise<Json> {
	const count = async (m: Machine, path: string, key: string) =>
		(await m.rows(path)).filter((r) => r[key]?.startsWith(ME)).length;
	await waitFor(async () => Object.values(await both()).flat().length === 0, 5000, 200);
	const of = async (path: string, key: string) => [
		await count(agent, path, key),
		await count(target, path, key),
	];
	const get = async (m: Machine, path: string) =>
		(await m.rest.rest("GET", path)) as Record<string, string>;
	const settings = async (m: Machine) => {
		// The target's host key is made anew on purpose; the rest must be back.
		const { "host-key-fingerprint": _, ...ssh } = await get(m, "/ip/ssh");
		const { "current-id": _id, secrets, enabled } = await get(m, "/tool/romon");
		return { ssh, romon: { enabled, "without secrets": secrets === "" } };
	};
	const row = async (path: string, wanted: string) =>
		(await target.rows(path)).find((r) => r["name"] === wanted)?.["disabled"];
	return {
		users: await of("/user", "name"),
		"public keys": await of("/user/ssh-keys", "user"),
		"private keys": await of("/user/ssh-keys/private", "user"),
		files: await of("/file", "name"),
		sessions: await both(),
		"trusted host keys": (await known()).length,
		agent: await settings(agent),
		target: await settings(target),
		"link port disabled": await row("/interface", "ether2"),
		"ssh service disabled": await row("/ip/service", "ssh"),
	};
}
/** What the parts set and put back as constants: each must be there before. */
function atBaseline(before: Json): boolean {
	const wanted: Record<string, Json> = {
		romon: { enabled: "true", "without secrets": true },
		ssh: {
			"password-authentication": "yes-if-no-key",
			"known-hosts-validation": "true",
			"known-hosts-trusted-subnets": "",
		},
	};
	return (
		[before["agent"], before["target"]].every((router) =>
			Object.entries(wanted).every(([menu, values]) =>
				Object.entries(values).every(
					([k, v]) => (router as Record<string, Json>)[menu]?.[k] === v,
				),
			),
		) &&
		before["link port disabled"] === "false" &&
		before["ssh service disabled"] === "false"
	);
}
const transcripts = join(LAB_DIR, "transcripts/s1");
mkdirSync(transcripts, { recursive: true });
await runPart({
	dir: import.meta.dir,
	leg: "s1",
	name,
	transcripts,
	snapshot,
	ready: atBaseline,
	body: async (report) => {
		// Trusted keys carry no name; there are none before a part.
		if ((await known()).length > 0) throw new Error("s1: a trusted key is there");
		onRestore(forget);
		try {
			await part.body(report);
		} finally {
			await Promise.allSettled(dialogs.map((d) => d.c.close()));
			await Promise.all(sessions.map((s) => s.close()));
			await endRelays();
		}
	},
	commands: [
		RELAY,
		"/user/add name=s1 group=full password=PLACEHOLDER",
		"/user/ssh-keys/add user=s1 key=PLACEHOLDER",
		"/user/ssh-keys/private/import user=s1 private-key-file=s1.pem",
		"/ip/ssh/known-hosts/add host=:: key=PLACEHOLDER",
		...part.commands,
	],
});
process.exit(0);
