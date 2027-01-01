// cspell:ignore pcaps
/**
 * Write what a leg captured: each router's NICs and its pcaps, by name, size
 * and frame count. The pcaps stay in LAB_DIR; this is what is committed.
 * Run it before `lab.ts down`, which forgets the MACs.
 *
 *   bun capture-manifest.ts <out.json>
 */
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	liveMachines,
	recordedMachines,
	requireOwned,
} from "./lab-machines.ts";
import { CAPTURE_DIR } from "./lab-secrets.ts";
import { isRomon } from "./overlay.ts";
import { parsePcap } from "./pcap.ts";

export interface CaptureManifest {
	[router: string]: {
		createdAt: string;
		/** MACs, ether1 first. */
		ether1: string;
		ether2: string;
		ether3?: string;
		captures: Array<{
			file: string;
			bytes: number;
			frames: number;
			romon: number;
			truncatedTail: number;
		}>;
	};
}

/** `20261230T002946Z` in quickchr's capture file name. */
const stampOf = (file: string) => file.match(/\d{8}T\d{6}Z/)?.[0] ?? "";

if (import.meta.main) {
	const out = process.argv[2];
	if (!out) throw new Error("usage: capture-manifest.ts <out.json>");
	const [recorded, live] = [recordedMachines(), liveMachines()];
	const manifest: CaptureManifest = {};
	for (const { name, createdAt } of recorded) {
		const [user, link, second] = requireOwned(name, recorded, live).networks;
		manifest[name] = {
			createdAt,
			ether1: user?.mac ?? "",
			ether2: link?.mac ?? "",
			...(second ? { ether3: second.mac } : {}),
			captures: readdirSync(CAPTURE_DIR)
				.filter((f) => /-ether[23]-/.test(f) && f.startsWith(`${name}-`))
				// An earlier lab's captures have the same machine names.
				.filter((f) => stampOf(f) >= createdAt.replace(/[-:]|\.\d+/g, ""))
				.sort()
				.map((file) => {
					const bytes = readFileSync(join(CAPTURE_DIR, file));
					const { frames, truncatedTail } = parsePcap(bytes);
					return {
						file,
						bytes: bytes.length,
						frames: frames.length,
						romon: frames.filter((f) => isRomon(f.bytes)).length,
						truncatedTail,
					};
				}),
		};
	}
	writeFileSync(out, `${JSON.stringify(manifest, null, "\t")}\n`);
}
