// cspell:ignore pcaps
/**
 * The lab's throwaway credentials: one JSON object, name -> value, in a file
 * only this user can read, outside the repo. Values never go to argv, chat or
 * a committed file.
 */
import { randomBytes } from "node:crypto";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/** Everything a leg keeps local: credentials, pcaps, raw transcripts. */
export const LAB_DIR =
	process.env["M2IR_ROMON_LAB"] ??
	join(homedir(), ".local", "state", "m2ir-romon");
export const SECRETS_PATH = join(LAB_DIR, "secrets.json");
export const CAPTURE_DIR = join(LAB_DIR, "captures");

export function readSecrets(path = SECRETS_PATH): Record<string, string> {
	if (!existsSync(path)) return {};
	return JSON.parse(readFileSync(path, "utf8")) as Record<string, string>;
}

export function saveSecret(
	name: string,
	value: string,
	path = SECRETS_PATH,
): void {
	const all = { ...readSecrets(path), [name]: value };
	mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
	writeFileSync(path, `${JSON.stringify(all, null, "\t")}\n`, { mode: 0o600 });
	chmodSync(path, 0o600);
}

/** The named credential, created on first use. */
export function labSecret(name: string, path = SECRETS_PATH): string {
	const known = readSecrets(path)[name];
	if (known !== undefined) return known;
	const value = `Lab-${randomBytes(12).toString("hex")}`;
	saveSecret(name, value, path);
	return value;
}
