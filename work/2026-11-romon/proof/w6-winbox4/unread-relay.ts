// cspell:ignore pcap
/**
 * A WinBox client that does not read what its relay link brings: does the agent
 * go on with RoMON for the others?
 *
 *   bun unread-relay.ts
 *
 * No writes. Our client talks to the agent through pausable.py, which stops
 * reading. `requests`: it goes on asking for the target's user list, about as
 * fast as the link can bring it. `terminal`: a terminal on the link prints
 * lines and gets no acknowledgement. A second client asks once a second, on a
 * link of its own and for the agent itself.
 */
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { encU32 } from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import { buildRequest } from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { labSecret } from "../../harness/lab-secrets.ts";
import { agent, type Json, type Machine, mustOpen, open, read, runPart, target } from "../../harness/leg.ts";
import { framesFrom, pcapEnd } from "../../harness/pcap.ts";
import { linkPath } from "../../harness/relay.ts";
import { Terminal } from "../../harness/terminal.ts";

const USERS = [13, 1];
const IDENTITY = [24, 1];
const GETALL = 0xfe0004;
const GET = 0xfe000d;
const PER_SECOND = 90;
const s1 = (ms: number) => Math.round(ms / 100) / 10;

/** The agent behind a forwarder that can stop reading. */
async function pausable() {
	const p = Bun.spawn(["python3", "-I", join(import.meta.dir, "pausable.py"), String(agent.winbox)], {
		stdin: "pipe",
		stdout: "pipe",
	});
	const lines = p.stdout.pipeThrough(new TextDecoderStream()).getReader();
	const port = Number((await lines.read()).value);
	return {
		machine: { ...agent, winbox: port } as Machine,
		say: async (word: "pause" | "resume" | "state") => {
			p.stdin.write(`${word}\n`);
			p.stdin.flush();
			return JSON.parse(String((await lines.read()).value)) as {
				bytes: number;
				ended: { at: number; how: string } | null;
			};
		},
		stop: () => p.kill(),
	};
}

/** Ask once a second until stopped; when were the answers? */
function watch(ask: () => Promise<{ status: string }>, t0: number) {
	const asked: Array<{ at: number; ok: boolean }> = [];
	let on = true;
	const done = (async () => {
		while (on) {
			const at = Date.now() - t0;
			const o = await ask().catch(() => ({ status: "error" }));
			asked.push({ at, ok: o.status !== "timeout" && o.status !== "error" });
			await Bun.sleep(1000);
		}
	})();
	return async () => {
		on = false;
		await done;
		return asked;
	};
}
const answers = (asked: Array<{ at: number; ok: boolean }>, from: number, to: number): Json => {
	const own = asked.filter((a) => a.at >= from && a.at < to);
	const bad = own.filter((a) => !a.ok);
	return {
		asked: own.length,
		"no answer in 3 s": bad.length,
		"the first of those, s": bad[0] ? s1(bad[0].at) : null,
	};
};

type Load = "requests" | "terminal";
async function once(report: (row: Json) => void, load: Load, stops: boolean, seconds: number, run: number) {
	const name = `${load} ${stops ? "unread" : "read"} ${run}`;
	const via = await pausable();
	let asking = true;
	try {
		const s = await open(name, via.machine, "lab-agent");
		const link = await mustOpen(s, name, "case-a");
		const beside = await open(`beside ${name}`, agent, "lab-agent");
		const own = await mustOpen(beside, `beside ${name}`, "case-b");
		let printed: Terminal | null = null;
		if (load === "terminal") {
			printed = (await Terminal.open(s, { prefix: [2, link], pass: labSecret("case-a") })).terminal;
			if (!printed) throw new Error("unread-relay: no terminal");
			await printed.readUntil((x) => x === "prompt", 8000);
		}
		const mark = pcapEnd(readFileSync(agent.pcap));
		const t0 = Date.now();
		const stopLink = watch(() => read(beside, own, "beside"), t0);
		const stopAgent = watch(() => beside.request(IDENTITY, GET, [], { timeoutMs: 3000 }), t0);
		await Bun.sleep(3000);
		const before = await via.say(stops ? "pause" : "state");
		const paused = Date.now() - t0;
		let sent = 0;
		const asker = (async () => {
			const from = Date.now();
			while (asking && load === "requests") {
				for (; sent < ((Date.now() - from) / 1000) * PER_SECOND; sent++)
					await s.send(
						buildRequest(linkPath(link, USERS), GETALL, s.sourceId, 1000 + sent, [encU32(0xfe000c, 5)]),
					);
				await Bun.sleep(20);
			}
		})();
		if (printed)
			await printed.type(":for i from=1 to=4000 do={:put \"line $i 0123456789012345678901234567890123456789\"}\r");
		await Bun.sleep(seconds * 1000);
		asking = false;
		await asker;
		const resumed = Date.now() - t0;
		const atEnd = await via.say(stops ? "resume" : "state");
		await Bun.sleep(8000);
		const [onLink, onAgent] = await Promise.all([stopLink(), stopAgent()]);
		const after = await read(s, link, "after").catch((e: Error) => ({ status: e.message }));
		const nic = Buffer.from(agent.nic.replaceAll(":", ""), "hex");
		const times = framesFrom(readFileSync(agent.pcap), mark)
			.filter((f) => {
				const b = Buffer.from(f.bytes);
				return b.subarray(6, 12).equals(nic) && b.readUInt16BE(12) === 0x88bf;
			})
			.map((f) => f.t);
		const start = times[0] ?? 0;
		const gap = times.slice(1).reduce(
			(most, t, i) => (t - (times[i] ?? 0) > most.s ? { s: t - (times[i] ?? 0), at: (times[i] ?? 0) - start } : most),
			{ s: 0, at: 0 },
		);
		report({
			case: `${load}, ${stops ? `not read for ${seconds} s` : `read for ${seconds} s`}, run ${run}`,
			"bytes read before": before.bytes,
			"the agent ended that connection at s": atEnd.ended
				? { at: s1(atEnd.ended.at * 1000 - t0), how: atEnd.ended.how }
				: null,
			"and after it was read again": (await via.say("state")).ended?.how ?? null,
			"stopped reading at s": stops ? s1(paused) : null,
			"read again at s": stops ? s1(resumed) : null,
			"requests sent": sent,
			"the longest the agent sent no RoMON frame, s": s1(gap.s * 1000),
			"which began at about s": s1(gap.at * 1000),
			"another client's link, in that time": answers(onLink, paused, resumed),
			"another client's link, after": answers(onLink, resumed, Number.POSITIVE_INFINITY),
			"the agent itself, in that time": answers(onAgent, paused, resumed),
			"the link that was not read, after": after.status,
		});
	} finally {
		asking = false;
		via.stop();
	}
}

const runs = Number(process.argv[2] ?? 2);
const only = process.argv[3];
await runPart({
	dir: import.meta.dir,
	leg: "w6",
	name: "unread-relay",
	// Thousands of user lists: the numbers go into the repo, the messages not.
	transcripts: join(homedir(), ".local/state/m2ir-romon/transcripts/w6"),
	commands: [],
	snapshot: async () => ({
		romon: await agent.rest.rest("GET", "/tool/romon"),
		users: (await target.rows("/user")).map((u) => `${u["name"]} ${u["group"]}`),
	}),
	body: async (report) => {
		for (let run = 1; run <= runs; run++) {
			for (const [load, stops, seconds] of [
				["requests", false, 20],
				["requests", true, 25],
				["terminal", true, 15],
			] as const)
				if (!only || only === `${load}-${stops ? "unread" : "read"}`) await once(report, load, stops, seconds, run);
		}
	},
});
process.exit(0);
