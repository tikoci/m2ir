/**
 * Run commands five times each over SSH exec and print the exit statuses.
 *
 *   bun work/2026-12-console-errors/probe-exit-status.ts [--busy] VERSION=PORT... < commands
 *
 * For throwaway CHRs on 127.0.0.1 whose `admin` has no password. A line of
 * the input is one command in v7 form; `/a/b c` is sent to v6 as `/a b c`. A
 * leading `!` says that the command must fail. `--busy` keeps the CPU of the
 * CHR busy with a script loop and then removes all script jobs. Prints one
 * JSON line per command and distinct reply, as in
 * fixtures/console-errors/exit-status.jsonl. A status of null means that the
 * command did not end within 10 seconds; it is not repeated.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ATTEMPTS = 5;
const LIMIT_MS = 10_000;
const args = Bun.argv.slice(2);
const busy = args[0] === "--busy";
const targets = args
	.slice(busy ? 1 : 0)
	.map((arg) => arg.split("=") as [string, string]);
if (!targets.length) throw new Error("Name a CHR, such as 7.25.3=9102.");
const commands = (await Bun.stdin.text()).split("\n").filter(Boolean);

const v6Form = (command: string) =>
	command.replace(
		/(?<![\w."=:])\/[a-z0-9-]+(?:\/[a-z0-9-]+)+/g,
		(path) => `/${path.slice(1).replaceAll("/", " ")}`,
	);

interface Row {
	command: string;
	fails: boolean;
	busy: boolean;
	reply: string;
	exit: Record<string, (number | null)[]>;
}

async function probe(version: string, port: string, dir: string) {
	const options = [
		...["-F", "none", "-S", join(dir, version), "-p", port],
		...["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null"].flatMap(
			(option) => ["-o", option],
		),
		...["LogLevel=ERROR", "PubkeyAuthentication=no"].flatMap((option) => [
			"-o",
			option,
		]),
		...["-o", "HostKeyAlgorithms=+ssh-rsa", "admin@127.0.0.1"],
	];
	const ssh = async (...args: string[]) => {
		const start = performance.now();
		const run = Bun.spawn(["ssh", "-n", ...args], {
			stdout: "pipe",
			stderr: "ignore",
			timeout: LIMIT_MS,
		});
		const reply = await new Response(run.stdout).text();
		const status = await run.exited;
		return {
			exit: performance.now() - start < LIMIT_MS ? status : null,
			reply: reply.replaceAll("\r", ""),
		};
	};
	// 255 is the status of ssh itself when the connection fails.
	const connect = async () => {
		const { exit } = await ssh("-M", "-N", "-f", ...options);
		if (exit !== 0) throw new Error(`${version}: no SSH login on ${port}.`);
	};
	const send = async (command: string) => {
		const run = await ssh(...options, command);
		if (run.exit !== 255) return run;
		await ssh("-O", "exit", ...options);
		await Bun.sleep(1000);
		await connect();
		const again = await ssh(...options, command);
		if (again.exit === 255)
			throw new Error(`${version}: ssh fails: ${command}`);
		return again;
	};
	await connect();
	const rows: Row[] = [];
	try {
		if (busy) {
			await ssh(...options, ':execute ":while (true) do={}"');
			await Bun.sleep(1000);
		}
		for (const line of commands) {
			const fails = line.startsWith("!");
			const typed = fails ? line.slice(1) : line;
			const command = version.startsWith("6.") ? v6Form(typed) : typed;
			for (let i = 0; i < ATTEMPTS; i++) {
				const run = await send(command);
				const reply = run.reply.trimEnd();
				let row = rows.find((r) => r.command === command && r.reply === reply);
				if (!row) {
					row = { command, fails, busy, reply, exit: { [version]: [] } };
					rows.push(row);
				}
				row.exit[version]?.push(run.exit);
				if (run.exit === null) break;
			}
		}
	} finally {
		if (busy) await ssh(...options, "/system script job remove [find]");
		await ssh("-O", "exit", ...options);
	}
	return rows;
}

const dir = mkdtempSync(join(tmpdir(), "ssh-"));
try {
	const merged = new Map<string, Row>();
	for (const row of (
		await Promise.all(
			targets.map(([version, port]) => probe(version, port, dir)),
		)
	).flat()) {
		const key = JSON.stringify([row.command, row.reply]);
		const known = merged.get(key);
		if (known) Object.assign(known.exit, row.exit);
		else merged.set(key, row);
	}
	for (const row of merged.values()) console.log(JSON.stringify(row));
} finally {
	rmSync(dir, { recursive: true, force: true });
}
