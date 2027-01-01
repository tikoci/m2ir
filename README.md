# m2ir

**An evidence-backed reference for MikroTik's binary protocols and data formats.**

`m2ir` collects hard-earned knowledge about RouterOS `nv::message` ("M2"),
WinBox communication, and related formats in YAML that humans and tools can
read directly. It brings together public research, binary analysis, and
experiments against real RouterOS instances, with sources and confidence
recorded alongside each finding.

The schema is the deliverable: a reusable knowledge base, with research
probes and repo tooling alongside it. You can browse it without installing
anything. m2ir's own schema and code are **CC0-1.0**; third-party material
keeps its own terms (see [License](#license)).

## Start here

- **Curious about how WinBox works?** Start with the
  [WinBox profile guide](profiles/winbox-ipc/README.md). It connects the
  transport, authentication, messages, and management handlers.
- **Decoding a packet capture?** Follow the
  [capture path in the agent map](llms.txt) to framing,
  authentication, encryption, and handler evidence. The proposed dissector
  and session-secret export still need implementation.
- **Investigating patched winbox.exe / winbox64.exe compatibility?** Follow
  the [compatibility path in the agent map](llms.txt)
  through the static patch review, client analysis, and canonical YAML.
- **Building a native WinBox backend?** Follow the
  [backend path in the agent map](llms.txt) to routing, typed fields,
  retrieval, pagination, writes, and notification gaps, plus existing
  implementation references.
- **Working with files or another protocol?** Use the
  [format and research index](profiles/README.md) for Dude databases,
  CDB/WBX saved connections, MNDP, RouterOS internal files, and related
  protocol leads. The three WinBox paths above are examples, not the
  repository's scope limit.
- **Sending an agent here?** Use [the agent reading map](llms.txt) as a focused reading
  map. [AGENTS.md](AGENTS.md) contains contributor instructions.

## WinBox 3, RouterOS 7.25, and the current research

RouterOS 7.25 raised the minimum supported WinBox version to 4.3, prompting
[community discussion and attempts to keep WinBox 3 working](https://forum.mikrotik.com/t/please-continue-supporting-winbox-3-many-of-us-prefer-the-classic-ui/274042).
If that brought you here, the collected protocol evidence should help you
investigate beyond a client version check. Successful login or a working
menu alone does not establish full compatibility.

Our [forum discussion of possible future changes](https://forum.mikrotik.com/t/general-discussion-on-stable-releases-cut-off-from-7-25-stable-announcement-thread/274031/120)
is motivation for investigation, not a confirmed account of MikroTik's
roadmap. The initial lab work demonstrates authenticated native WinBox
queries on RouterOS **6.49.23 and 7.25**. Later attribute experiments include
**7.26beta4**, selected **7.26beta5** checks, and limited **7.16.2** hardware
observations; each YAML entry records its own scope. This does not establish
compatibility for every client, handler, device, or later RouterOS release.

The ongoing research combines WinBox client analysis with REA/Ghidra,
RouterOS binary analysis, and live probes using
[tikoci/quickchr](https://github.com/tikoci/quickchr). Findings have landed
in the canonical YAML: handshake corrections, session crypto,
version-scoped process identities, GUI handler/field mappings, native
retrieval and pagination semantics, the worker/shim process registry, and
the on-disk persistence rules for rows created over the protocol
(owner-token rows are reaped at boot; untokened rows persist).
The [WinBox profile guide](profiles/winbox-ipc/README.md) summarizes what
is known, in administrator terms. Follow the
[client analysis](work/2026-10-winbox-client-re/README.md) and
[CHR research](work/2026-10-chr-extraction/README.md) for the investigation
trail; the [live probe findings](work/2026-10-chr-extraction/ws3c-prober-findings.md)
record tested behavior and remaining gaps.
The [WinBox 3 patch review](work/2026-11-winbox3-patches/README.md)
connects version gates and GUI descriptor/parser breaks to that evidence.
It reviews sources statically; it does not verify patched client behavior.

That CHR-lab series (§§16–47 of the findings) is at a natural stopping
point: its remaining items need real RouterBOARD hardware, LTE/CAPsMAN/PPP
peers, or user credentials, or are small bounded residues. They are listed
as parked in the profile guide rather than chased further here. The
configuration-attribute follow-on has since produced a
[schema-aware experiment harness](work/2026-11-winbox-attributes/harness/README.md),
[sanitized replay fixtures](fixtures/README.md), and further YAML mappings.
Its [handoff](work/2026-11-winbox-attributes/handoff.yaml) records completed
batches and remaining work; the
[execution plan](work/2026-11-winbox-attributes/attribute-discovery-plan.md)
preserves the methodology and historical sequence.

## What this knowledge enables

[tikoci/centrs](https://github.com/tikoci/centrs) already consumes m2ir:
its shared EC-SRP5 implementation and regression vectors use this repo's
authentication findings for MAC-Telnet and bandwidth-test traffic. The
[implementation trail](profiles/winbox-ipc/README.md#existing-consumers-and-implementation-status)
pins the inspected revision and links source, tests, provenance, and status.
At that revision, WinBox terminal execution is still `not-started`; shared
authentication does not implement a native WinBox configuration backend.

Native WinBox data access is a further application of the
[GUI handler catalog](profiles/winbox-ipc/gui-handlers.yaml): which handler
owns a field, what its TLV (type-length-value) means, and how replies and
notifications behave. Retrieval, pagination, and selected write/persistence
experiments are recorded with per-handler limits; notification lifecycle
and wider handler coverage remain open. Compare efficiency by measuring
the target workload, including pagination, projection, and change handling.

Another goal is a **better Wireshark dissector for WinBox IPC**, with
schema-derived field names, context-aware handler decoding, and eventually
encrypted-session analysis when session secrets are available. The same
dissector could serve humans in Wireshark and agents through TShark's
structured output, supporting compatibility investigations and regression
tests. See the [dissector proposal](work/2026-10-winbox-dissector/dissector-proposal.md)
for the evidence, suggested milestones, and open decisions. Implementation
has not been committed to this repo or a separate project yet; the YAML
here remains the shared source of protocol knowledge.

## What is covered

| Area | Current coverage |
|---|---|
| [M2 wire grammar](physical/nv-message.yaml) | Headers, types, compact encodings, and nested messages |
| [WinBox IPC](profiles/winbox-ipc/) | Transport, EC-SRP5 authentication, session encryption, system/session keys, commands, errors, processes, and selected GUI handlers; see the profile guide for coverage counts |
| [The Dude on disk](profiles/dude-on-disk/) | Initial object-class and field catalogs, with upstream cross-checks |
| [MNDP](profiles/mndp/) | Datagram grammar, TLVs 1–19 with version scope, requests, layout by version, and timing, grounded on RouterOS 6.49 to 7.26beta5 |
| [RoMON](profiles/romon/) | Frame grammar, discovery records, ping and streams on RouterOS 7.25.3, up to two hops, with secrets; opening and using a link through an agent is in [mproxy](profiles/winbox-ipc/mproxy.yaml) |
| [WinBox CDB](profiles/winbox-cdb/) | Saved-connections container, file encryption, and record keys, checked against files saved by WinBox 4 |
| [Cross-profile concepts](concepts/) | Planned semantic identities shared between profiles |

Coverage is incremental. A populated schema is not a claim that an entire
protocol is understood. Handler IDs and field meanings can depend on the
RouterOS version and context; check the evidence attached to the entry you
intend to use.
The [format and research index](profiles/README.md) also routes to material
outside populated profiles: WBX sources, `.x3` extraction/decoder work,
store persistence evidence, and leads for MAC-WinBox, terminal access,
and other RouterOS artifacts. A research link does not imply a
complete grammar, decoder, or interoperability guarantee.

## Reading and contributing

The layers separate **bytes** (`physical/`), **meaning in a usage context**
(`profiles/`), and **shared semantic identity** (`concepts/`).
[DESIGN.md](DESIGN.md) explains the format and confidence levels. YAML is
canonical; the original [Kaitai strawman](profiles/winbox-ipc/strawman/)
is preserved as source evidence.

Protocol explanations belong in the schema's `notes:`, `evidence:`, and
`revision-history:` attributes. Exploratory findings and reproducible
research stay in [`work/`](work/) until ready to promote. Contributions
are most useful when they identify the tested version, preserve a source
or sanitized observation, and distinguish an observation from an inference.

### Submit a discovery

**Issues and pull requests are welcome, including partial findings and
corrections from agents.** [Open an issue](https://github.com/tikoci/m2ir/issues/new)
to share an observation, unknown TLV, negative result, or reproduction you
cannot yet turn into a schema change. For a concrete change, send a
[pull request](https://github.com/tikoci/m2ir/compare) with the evidence and
proposed YAML or research update. Maintainers will reproduce or cross-check
the finding against its sources and version scope before accepting it into
canonical schema; a useful submission need not arrive fully proven.

Include the affected format/profile, m2ir revision, exact RouterOS and
client versions (plus architecture/binary hash when relevant), numeric
route/tag and wire type, observed versus expected behavior, and a public
source or sanitized minimal sample with reproduction steps. Keep proposed
meanings separate from observed bytes; unresolved IDs can stay unknown.
Do not submit credentials, session secrets, private device data, or raw
saved-connection/database files containing them.

Help with **TLV collection and attribute mapping** is especially welcome:
start at the [handler catalog](profiles/winbox-ipc/gui-handlers.yaml)'s
unknown fields and gaps, then the
[attribute handoff](work/2026-11-winbox-attributes/handoff.yaml) for completed
experiments and remaining work. The
[candidate inventory](work/2026-11-winbox-attributes/candidates.yaml) and
[discovery methodology](work/2026-11-winbox-attributes/attribute-discovery-plan.md)
help design a bounded experiment; CLI candidates alone do not establish
native field IDs. Use the
[harness guide](work/2026-11-winbox-attributes/harness/README.md) and
[fixture guide](fixtures/README.md) to preserve evidence. Reports of absent
fields, type/version differences, and failed hypotheses are useful too.

For other formats, use the [format and research index](profiles/README.md)
to find the relevant schema or source lead. Keep exploratory submissions
under `work/`; promote supported findings into YAML with `confidence:`,
`evidence:`, and any corrective `revision-history:`. For local changes,
follow [AGENTS.md](AGENTS.md) and the applicable path rules, run
`bun run lint:ci`, and run relevant existing tests for changed mappings.

See [BOOTSTRAP.md](BOOTSTRAP.md) for Bun setup and validation, and
[CREDITS.md](CREDITS.md) for the upstream work this reference builds on.

## Stable public entrypoints

For downstream skills such as
[routeros-skills#55](https://github.com/tikoci/routeros-skills/issues/55),
use these maintained URLs, then follow their links to current details:

- [README](https://github.com/tikoci/m2ir/blob/main/README.md) — mission, coverage, and discovery submissions.
- [Agent reading map](https://raw.githubusercontent.com/tikoci/m2ir/main/llms.txt) — example task paths, broader format/research discovery, evidence, and tooling.
- [Format and research index](https://github.com/tikoci/m2ir/blob/main/profiles/README.md) — file-based formats, other protocols, placeholders, and source leads.
- [WinBox profile guide](https://github.com/tikoci/m2ir/blob/main/profiles/winbox-ipc/README.md) — human orientation, implementation references, and limitations.

The WinBox examples should help a skill route common tasks without hiding
other formats and research. Include a path back to discovery submissions
when an agent learns something new. Keep field tables, patch inventories,
counts, and research status here.
Record the m2ir commit and exact RouterOS/client versions when using them;
`main` links discover current knowledge but do not pin a reproduction.

## License

m2ir is released under [CC0-1.0](LICENSE), a public-domain dedication
with a fallback license where dedication is not possible. You can copy,
change, vendor, or generate code from anything m2ir authored without
asking and without attribution. Citing the m2ir commit you used is still the best way
to make your work reproducible.

CC0-1.0 covers everything m2ir authors:

- the schema YAML in `physical/`, `concepts/`, and `profiles/`
- sanitized evidence in `fixtures/` and `work/`
- the documentation: this README, [DESIGN.md](DESIGN.md), the
  [agent reading map](llms.txt), and the other Markdown files
- the code: repo tooling in `src/`, tests in `test/`, and the probes and
  harnesses under `work/`

The code uses the same license as the schema, so a project that vendors
YAML and copies a probe that reads it has one license to track, not two.

CC0-1.0 cannot waive rights m2ir does not hold. Material from elsewhere
keeps its own terms, even inside a file that is otherwise covered:

- MikroTik's own material: disassembly listings and strings taken from
  RouterOS binaries (such as
  `work/2026-10-chr-extraction/sys2-res-getall.asm.txt`) and RouterOS
  output recorded in evidence (such as the replies under
  `work/2026-10-chr-extraction/ws3c/ev/`)
- `work/2026-10-chr-extraction/ws3c/ec-srp5.ts`, which follows
  [centrs](https://github.com/tikoci/centrs)'s `src/protocols/ec-srp5.ts`
  (MIT). That file is itself a port of `mtwei.c` from
  [MAC-Telnet](https://github.com/haakonnessjoen/MAC-Telnet)
  (GPL-2.0-or-later). Treat the probe under those terms, not CC0-1.0.
- the Kaitai strawman in `profiles/winbox-ipc/strawman/` and the imported
  notes in `work/2026-05-m2ir-bootstrap/`, which come from
  [subixonfire/winbox-terminal-protocol](https://github.com/subixonfire/winbox-terminal-protocol)
  (MIT). Each folder keeps the upstream notice in its own `LICENSE`.
- text or tables quoted or transcribed from the upstream projects in
  [CREDITS.md](CREDITS.md), which keep the notices their licenses require

CC0-1.0 grants no trademark or patent rights; MikroTik, RouterOS, and
WinBox are MikroTik's trademarks.

Contributions submitted for inclusion, such as a pull request or an issue
finding you ask to have added, are accepted under CC0-1.0. Submit only
material you have the right to dedicate, and say where anything you copied
came from.
