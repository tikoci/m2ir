# profiles/winbox-cdb/

The WinBox client's saved-connections file (`*.cdb`): one `nv::message`
per saved connection, with the same namespaces as `winbox-ipc/`, and
optional password encryption.

[`profile.yaml`](profile.yaml) is canonical. The traps a reader hits first:

- **There is no record type.** `0xfe0001` is `STD_ID`, a row id. Earlier
  versions of this page and of centrs read it as MAC target, IP admin, IP
  user, or RoMON neighbor / target. Tell entries apart by the address in
  `HOST` and by whether `ROMON_AGENT` is empty.
- **Match the full 24-bit key.** `0x000001` is the address and `0xfe0001`
  is the row id.
- **There is no record header.** The four bytes after `M2` are a boolean
  entry, `KEEP_PASSWORD`.
- **Row ids may be 32-bit** (tcode `0x08`), even in a file of a few rows,
  and have gaps.

The [grounding notes](../../work/2026-12-winbox-cdb-grounding/README.md)
hold the method and limits. The
[source inventory](../../work/2026-05-winbox-nova-sources/winbox-nova-source-inventory.md)
has WBX parsing and WBX/CDB conversion leads. Saved RoMON entries do not
document the RoMON protocol: see [`profiles/romon/`](../romon/) for that.

Saved connections may contain credentials. Submit only sanitized minimal
samples, through the
[discovery submission path](../../README.md#submit-a-discovery).
