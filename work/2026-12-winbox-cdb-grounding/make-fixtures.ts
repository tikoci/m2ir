// Copies WinBox-written CDB samples from a centrs checkout into
// fixtures/winbox-cdb/samples.json as hex. It does not parse them: the test
// does that, against the YAML.
//
// Run: bun work/2026-12-winbox-cdb-grounding/make-fixtures.ts <centrs checkout> [git ref]

import { $ } from "bun";

const [checkout, ref = "368d959b6f31e9a418f32129aef2ade1207439a2"] =
	process.argv.slice(2);
if (!checkout) throw new Error("usage: make-fixtures.ts <centrs checkout>");

const dir = "test/fixtures/winbox-cdb";
// centrs wrote these four, so they are not evidence of what WinBox writes.
const centrsWritten = /^encrypted-(min|user-.*)-(123|321)\.cdb$/;
// All credentials in these samples are fake; the file passwords are public.
const filePasswords: Record<string, string> = {
	"encrypted-min-with-one-normal-one-romon.cdb": "123",
	"encrypted-saved-by-winbox-4.5-test-one.cdb": "test-one",
};

const listing =
	await $`git -C ${checkout} ls-tree --name-only ${ref} ${dir}/`.text();
const samples = [];
for (const path of listing.trim().split("\n")) {
	const file = path.slice(dir.length + 1);
	if (centrsWritten.test(file)) continue;
	const bytes =
		await $`git -C ${checkout} cat-file blob ${`${ref}:${path}`}`.arrayBuffer();
	samples.push({
		file,
		"file-password": filePasswords[file] ?? null,
		hex: Buffer.from(bytes).toString("hex"),
	});
}

const out = `${import.meta.dir}/../../fixtures/winbox-cdb/samples.json`;
const provenance = {
	source: `tikoci/centrs ${dir}/ at ${ref}`,
	writer:
		"WinBox 4; the version is recorded only for encrypted-saved-by-winbox-4.5-test-one.cdb",
	sanitization:
		"synthetic samples: documentation or lab addresses, fake credentials",
};
await Bun.write(out, JSON.stringify({ provenance, samples }, null, "\t"));
await $`bunx biome format --write ${out}`.quiet();
console.log(`${samples.length} samples`);
