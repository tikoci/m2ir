// cspell:ignore axo
/**
 * The middle of a link between two lab routers (wire.py). Each frame a router
 * sends comes to `onFrame`, which says whether it goes on to the other one.
 */
import { join } from "node:path";
import {
	HANDOFF,
	liveMachines,
	recordedMachines,
	requireOwned,
} from "./lab-machines.ts";
import type { Machine } from "./leg.ts";

/** `a` and `b` are the two ends. `ms` is the time the frame left its router. */
export type End = "a" | "b";
export type Pass = (from: End, frame: Buffer, ms: number) => boolean;

/** The socket a NIC listens on, from the router's QEMU command line. */
function socketOf(m: Machine): string {
	requireOwned(m.name, recordedMachines(HANDOFF), liveMachines());
	const ps = Bun.spawnSync(["ps", "-axo", "command"]).stdout.toString();
	const args = ps
		.split("\n")
		.find((l) => l.includes(`file=${m.pcap}`))
		?.split(/\s+/);
	const netdev = args
		?.find((a) => a.includes(`file=${m.pcap}`))
		?.match(/netdev=([^,\s]+)/)?.[1];
	const path = args
		?.find(
			(a) => a.split(",").includes(`id=${netdev}`) && a.includes("local.path="),
		)
		?.match(/local\.path=([^,\s]+)/)?.[1];
	if (!path) throw new Error(`wire: no socket for ${m.name}`);
	return path;
}

export class Wire {
	readonly #p: Bun.Subprocess<"pipe", "pipe", "inherit">;
	readonly #reading: Promise<void>;
	#ready = Promise.withResolvers<void>();
	onFrame: Pass = () => true;

	constructor(a: Machine, b: Machine) {
		this.#p = Bun.spawn(
			[
				"python3",
				"-I",
				join(import.meta.dir, "wire.py"),
				socketOf(a),
				socketOf(b),
			],
			{ stdin: "pipe", stdout: "pipe", stderr: "inherit" },
		);
		this.#reading = this.#read();
	}
	get ready(): Promise<void> {
		return this.#ready.promise;
	}
	async #read(): Promise<void> {
		const decoder = new TextDecoder();
		let rest = "";
		for await (const chunk of this.#p.stdout) {
			const lines = (rest + decoder.decode(chunk, { stream: true })).split(
				"\n",
			);
			rest = lines.pop() ?? "";
			for (const line of lines) {
				const [from, ms, hex] = line.split(" ");
				if (from === "ready") this.#ready.resolve();
				else if (hex && (from === "a" || from === "b")) {
					const frame = Buffer.from(hex, "hex");
					if (this.onFrame(from, frame, Number(ms)))
						this.send(from === "a" ? "b" : "a", frame);
				}
			}
		}
		this.#ready.reject(new Error("wire: ended"));
	}
	send(to: End, ...frames: Buffer[]): void {
		for (const f of frames) this.#p.stdin.write(`${to} ${f.toString("hex")}\n`);
		this.#p.stdin.flush();
	}
	/** Both routers talk to each other again. */
	async close(): Promise<void> {
		this.#p.stdin.end();
		await this.#p.exited;
		await this.#reading;
	}
}
