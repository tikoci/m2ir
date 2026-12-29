/**
 * Fail if any file holds a lab credential, as text, hex, base64 or another
 * encoding (see findLeaks). Run it on everything a leg wrote before staging.
 *
 *   bun check-redaction.ts <file or directory>...
 *
 * Prints the credential's name, never its value. Exit 1 = leak; exit 2 = the
 * check could not run (no credentials, nothing to scan), which is not a pass.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { readSecrets, SECRETS_PATH } from "./lab-secrets.ts";
import { findLeaks } from "./redact.ts";

function refuse(why: string): never {
	console.error(`check-redaction: ${why}`);
	process.exit(2);
}

const paths = process.argv.slice(2);
if (paths.length === 0) refuse("name the files or directories to scan");
const secrets = readSecrets();
if (Object.keys(secrets).length === 0)
	refuse(`no credentials in ${SECRETS_PATH}`);

const files = paths.flatMap((p) => {
	if (!existsSync(p)) refuse(`${p} does not exist`);
	if (!statSync(p).isDirectory()) return [p];
	return readdirSync(p, { recursive: true, encoding: "utf8" })
		.map((f) => join(p, f))
		.filter((f) => statSync(f).isFile());
});
if (files.length === 0) refuse("nothing to scan");

let leaks = 0;
for (const f of files)
	for (const { secret, form } of findLeaks(readFileSync(f), secrets)) {
		leaks++;
		console.error(`LEAK ${f}: ${secret} as ${form}`);
	}
console.log(
	`check-redaction: ${files.length} file(s), ${Object.keys(secrets).length} credential(s), ${leaks} leak(s)`,
);
process.exit(leaks > 0 ? 1 : 0);
