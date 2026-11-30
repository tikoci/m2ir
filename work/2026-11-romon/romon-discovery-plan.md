# RoMON protocol discovery — execution plan

<!-- cspell:ignore llms cliref syscap unsquashfs grawity genl uclibc hmac romondisco wayback getall tlv tcode ECF unanalyzed unk dport dfref romonport PORTOPEN PORTCLOSE pcaps unblind untranscribed oneline -->

Status: proposed execution sequence, grounded in repository inspection,
public-source harvest, and static binary recon on 2026-11-02, starting at
commit `53649dc`. This is research planning, not a protocol specification
or a claim of completed mapping. Canonical results belong in a new
`profiles/romon/` tree (raw-Ethernet grammar, not `nv-message`).

## Why this track exists

`tikoci/centrs` plans a `romon` transport (`execute` capability, currently
`implemented: false`, lower priority than mac-telnet) so it can reach
routers with broken IP configuration through the management overlay. No
in-tree profile covers RoMON today: prior mentions are a suspicion of
"RoMON tunneling" in `DESIGN.md`, CDB `romonAgent`/target record shapes,
and a policy-catalog label. This track grounds the wire protocol first,
then hands centrs a codec-ready schema.

## Pinned version decisions (2026-11-02)

- Primary lab version is **7.25** (x86 CHR), matching the existing
  extracts and the winbox-ipc evidence base.
- Drift check on **7.26beta4** once the pilot passes; static evidence
  says drift will be small (see below), so this is a re-run, not a
  second discovery effort.
- Targeted regression on **6.49.23**, not a per-slice blocker. Static
  recon finds the two `romon` binaries wire-identical (~95% of v6 log
  strings retained verbatim in v7, all 52 `ECF` assert predicates
  identical, `.text` +1%).
- `manual.mikrotik.com` RoMON pages read as version 7.26 unless noted.

## Outcome and boundaries

Make the schema useful for a native RoMON speaker and `centrs explain`:
given a version, a captured frame, and an offset, explain the header,
message type, route elements, TLV tags, and stream parameters, with
evidence. Support the reverse question too: which frames and parameters
implement discover, ping, and overlay data transport? CLI names are
aliases and experimental controls, not the identity of the protocol.

The first deliverable is a repeatable ether-capture pipeline plus a
small, fully investigated slice (frame header + discover). Subsequent
batches expand that slice without redoing capture tooling or prior
negative research. Do not reopen the parked winbox-ipc hardware/134/
license/terminal work to begin this phase.

Sequencing against winbox-ipc: static and source work (R0, package A,
static halves of B/C) may run now — they touch no lab VM and no shared
canonical file. Live capture legs wait until the winbox-ipc probe track
lands, so one track at a time owns lab scheduling and harness
conventions. A live leg started early needs explicit user approval.

Read `README.md`, `DESIGN.md`, `llms.txt`, the WinBox profile guide, and
applicable `.github/instructions/` first. Then read the harvested source
inventory (`source-inventory.yaml` in this directory). Harvest notes can
contain unconfirmed third-party claims; the schema outranks them.

## Source strategy

Use three complementary sources, preserving disagreements:

- **Docs and CLI reference:** menu paths, argument names, defaults,
  enums, changelogs, and the documented behavior envelope (EtherType,
  multicast MAC, secrets rotation, port cost/forbid, discover columns).
  These define useful experiments, not wire identities.
- **Implementation evidence:** the `romon` userland binary (both
  versions extracted and hash-verified), the `romon.ko` kernel module
  (unanalyzed follow-up), and the grawity out-of-tree dissector as a
  strawman map. Tie every address to a binary hash, architecture, and
  exact version.
- **Live ether observations:** exact frames on disposable CHR pairs and
  chains, captured host-side. These prove what crosses this transport;
  CLI/REST observations independently check the resulting state.

The grawity dissector is evidence, not canon — the same rule as Kaitai
in `DESIGN.md` §2. When its map and a capture disagree, the capture
wins and the disagreement is recorded in `revision-history:`.

### What the harvest already established (R0)

Full citations in `source-inventory.yaml` (S1–S10, N1–N6). Essentials:

- Frames are raw Ethernet: EtherType `0x88bf`, destination multicast
  `01:80:c2:00:88:bf`, independent of L2/L3 configuration. No
  encryption; secrets give MD5 message auth, integrity, and replay
  protection. Per-router RoMON ID (MAC-derived or configured).
- Menus: `/tool/romon` (enabled, id, secrets; read-only current-id),
  `/tool/romon/port` (physical ports only, wildcard `all`, forbid, cost,
  per-port secrets), `discover` (address/cost/hops/path/l2mtu/identity/
  version/board/uptime), `ping`, `ssh` (works with no IP on the target).
- Strawman header (grawity, unconfirmed): u8 type, u8 unk1, u16 length,
  24-byte unk2 ("HMAC?"), 6-byte src ID, 6-byte dst ID, then a
  source-route (u8 num_links, u8 link_ptr, per-link u32 + MAC). Types
  `{1=Discover, 2=DiscoverResp, 3=Data, 4=SeqErr, 5=Hello}`. Discovery
  TLV tags `{1=Route, 3=Identity, 5=Board}`, tag 4 binary version bytes;
  tag 2 unmapped. Data sub-header is TCP-like with dport 3 → SSH and
  dport 4 → WinBox. Open: the 24-byte auth field layout (MD5 is 16 B),
  flag/type byte values, missing tag 2.
- No upstream Wireshark dissector (dfref 404) and no open-source
  RoMON speaker in any language; the grawity relay only bridges frames
  and tik_topology drives discovery over API-SSL, not the wire.
- Rosetta (read-only, `ros-help-0.12.0.db`, schema 12): 15 `cliref`
  entries (5 romon paths × 3 manual versions), 108 romon fields,
  127 romon command paths, 7 category=romon changelog notes.

### What static recon already established (R0)

Binaries extracted with the documented `unsquashfs` method and verified:
6.49.23 `romon` 80,108 B (`800863ae…33005b`), 7.25 `romon` 88,152 B
(`3c4bf9ad…dc8d20`); both stripped 32-bit i386. Architecture from log
prefixes and asserts: `Fwd` (L2 forward/dispatch), `Stream` (TCP-like
state machine), `SocketPort`/`EchoPort`/`Ping`, config over
`AMap`/`AHolder`/`nv::Handler`, stores at `/nova/store/romon` and
`/nova/store/romonport`, kernel boundary via genl family `ROMON` and
`misc/romon.ko`. Tunnel hooks named in strings: `sshIncomingStream`,
`winboxIncomingStream`, `PORTOPEN`/`PORTCLOSE`/`PORT_REJECTED`. The
recon report (subagent, 2026-11-02) names six disassembly entry points
with virtual addresses for both versions; the first worker re-derives
them rather than trusting the report blindly. Full strings/imports
tables live in that leg's scratch record, not in this plan.

### Existing work to reuse

- `work/2026-10-chr-extraction/`: extraction method, pinned images,
  `novabin-*.sha256` hashes, and the `ws3c/*.ts` capture/session
  patterns. The M2 codec itself does not transfer (different grammar);
  the capture discipline (lossless bytes, direction, correlation,
  redaction rules) does.
- quickchr `socket::<name>` L2 links and the host-side L2 capture
  recipe (`docs/mndp.md` in quickchr): the lab shape for ether capture.
- centrs `src/data/winbox-cdb.ts`: parsed `romonAgent`/neighbor/target
  shapes for the WinBox-agent leg (R8).
- `src/tooling/` schema adapters and `src/schema/m2ir.schema.json`
  conventions for the promotion package (D). Passing YAML lint does not
  establish wire-mapping correctness.
- This track's own `proof/` anatomy, brief/handoff checklists, reviewer
  protocol, and budget vocabulary are ported from the winbox-attributes
  track and restated under package E so workers need no other plan.

## Work packages and dependency gates

All new tooling uses Bun/TypeScript. Keep experimental tooling and
candidate records in this directory; promote reusable validated tooling
to `src/` with tests when its interface settles. The names below are
planned artifacts, not commands that exist today.

### A. Inventory and candidate ledger

Inputs: local Rosetta database, harvested public sources, the grawity
strawman map, static recon tables, and (later) captured frames.

1. Open `~/.rosetta/ros-help-0.12.0.db` read-only using `bun:sqlite`.
   Record database hash, schema metadata, source URLs, source version,
   and query text. Database filename/version is not the RouterOS
   version. Re-verify the R0 counts (15 entries, 108 fields, 7
   changelog notes) with the extraction queries below before trusting
   them in a new session.
2. Export a bounded candidate inventory for the pilot message families.
   Keep version trees separate; deduplicate aliases without discarding
   source records. Do not copy the database or bulk vendor prose into
   the CC0 schema; retain concise facts and precise citations.
3. Reconstruct candidate wire tuples from strawman + static + captures.
   Keep unknown fields, unmapped tags, and unsupported representations
   visible. The grawity map seeds hypotheses; only captures and
   disassembly promote them.
4. Join by version/menu/behavior only to suggest experiments. Never
   join by spelling, ordinal position, similar values, or CLI type and
   declare the resulting numeric mapping proven.

Output: generated `source-inventory.yaml` provenance/counts section
(the hand seed in this directory stays as the R0 record) and
`candidates.yaml`, with reproducible extraction commands and counts.
Keep a separate status for each claim: candidate, observed,
discriminated, corroborated, promoted, contradicted, or blocked. This
workflow status does not replace schema `confidence:`.

Minimum ledger identity: exact RouterOS version/build, architecture,
package set, frame role (header/route/TLV/stream), byte offset and
width, message type, TLV tag or stream port where applicable, and
encoding. Fields with the same number in different message types are
different records. Record CLI aliases as zero-or-more links.

Acceptance: the inventory can be regenerated; every pilot candidate has
a source and scope; unmapped CLI metadata is distinguishable from
unmapped wire fields; there is no fabricated global coverage
denominator.

Pilot Rosetta queries (read-only; adapt paths after re-verifying the
schema — table/column names below are the winbox-track precedent, not
yet executed against romon paths):

```sql
SELECT p.manual_version, e.source_path, e.source_type, count(*) AS fields
FROM cliref_fields f
JOIN cliref_entries e ON e.id = f.entry_id
JOIN cliref_pages p ON p.id = e.page_id
WHERE e.source_path LIKE 'tool/romon%'
GROUP BY p.manual_version, e.source_path, e.source_type;

SELECT version, title, body FROM changelogs WHERE category = 'romon';
```

### B. Build the ether capture harness

Build this alongside A, then freeze a small shared interface before
fan-out. The harness needs:

- A lossless ether-capture layer for exact frames: full L2 bytes,
  direction relative to each VM, capture point, timestamps, and decode
  errors. Capture host-side (or peer-side), never on the sending
  router alone — the on-router sniffer is blind to received RoMON
  frames. Preserve unknown bytes, ordering, and repeats.
- A romon codec: decode per the hypothesized grammar with
  schema-derived names and numeric fallback. Load the actual canonical
  YAML once D exists; report disagreement and absent coverage without
  mutating the schema. An unknown message type or TLV tag with unknown
  length must stop parsing explicitly while retaining the original
  frame; never skip an invented length to fit a candidate.
- A two-VM L2 lab (quickchr `socket::<name>` link) plus a documented
  three-VM chain shape for forwarding work. Each worker gets disjoint
  named VMs/ports; never share a mutable pair of routers between
  workers. Use centrs for validated CLI/REST control operations;
  experiment traffic stays in this native harness.
- An experiment runner: baseline, controlled mutation, observation,
  reversal, cleanup verification, and resumable results. Stop a slice
  if cleanup fails or capture output becomes incomplete.
- Explicit target/version checks and mutation opt-in limited to
  disposable lab instances. Pin quickchr and its invocation contract;
  read quickchr/centrs skills at execution time.

Credential and artifact boundary: RoMON secrets are the auth material
under study. Captures taken with secrets enabled are handled like
auth material: secrets stay local, never command-line literals or
committed bytes; committed fixtures use secrets-disabled captures or
redacted auth fields labeled as derived, never as original bytes.
Raw pcaps stay local with hashes recorded; committed evidence is small
decoded frame JSON (tracked under `work/**/proof/**/*.json`, already
allowed by `.gitignore`). Raw binary/extraction trees stay outside the
repo as instructed by the CHR research README.

Output: capture/codec modules, offline tests, and a small live smoke
report (two VMs discover each other; frames decode against the
strawman map with disagreements listed). Local external dependencies
must be documented; do not require Ghidra or running CHR for
ordinary CI.

Acceptance before bulk captures:

- Known independent fixtures validate the ether header, length
  handling, route elements, TLV framing, and stream sub-header,
  including negative length/bounds cases. Expected bytes are not
  generated solely by the codec under test.
- Capture-point coverage is demonstrated: the same exchange recorded
  at two points shows both directions; a sniffer-blindness control
  (on-router capture missing rx) is on record once, then relied upon.
- A disposable 7.25 CHR pair smoke test discovers and decodes; cleanup
  and manifest capture succeed.

### C. Prove the method on a small slice

Start on **7.25**. After the pilot passes, repeat on **7.26beta4**
and record build/channel explicitly; use 6.49.23 for targeted
regression given the wire-identical static finding.

Pilot order:

1. Frame header census: capture hello/discover traffic on a quiet
   pair; ground every header byte against the strawman map
   (type/length/auth/src/dst/route-prefix). Confirm or correct the
   24-byte auth field's framing with secrets disabled first.
2. Discover/discover-response TLV map: drive `/tool/romon/discover`,
   map tags 1/3/4/5, and close the missing tag 2 (present-and-named,
   present-but-opaque, or absent-on-the-wire).
3. Secrets discrimination: secrets off vs on, then a rotation step.
   Establish which bytes change, whether replay protection is
   observable (sequence/counter behavior), and what a secret-mismatched
   peer sees. Secrets-on captures follow the credential boundary.
4. One forwarding observation on the three-VM chain, chosen only after
   R1–R3 ground the header: cost accumulation and `path`/`hops` vs the
   discover table. If the chain is not yet stable, finish the pilot
   with an explicit forwarding blocker rather than forcing it.

For each writable/mutable candidate, run this experiment sequence:

1. Record initial CLI/native state on both VMs and two unchanged
   captures to identify volatile fields; identify peers by stable
   RoMON ID, not capture order.
2. Change one property through the independent control interface
   (enable, id, secrets, port cost/forbid), choosing distinctive
   values A and B; collect complete captures after each.
3. Reverse to A and repeat. Enumerate every changed byte, including
   dependent/derived values; do not name the first changed field
   automatically.
4. Use discriminating controls: one enum value or flag at a time;
   secrets rotation step-by-step per the documented procedure; cost
   changes isolated from topology changes. Do not erase volatile
   fields from the source artifact.
5. Once representation and target are grounded, perform the inverse
   native action where one exists (e.g. drive the peer to emit the
   predicted frame) and verify the capture matches.
6. Restore state or destroy the disposable VMs and record the outcome.

For read-only/derived fields, replace write reversal with a controlled
stimulus or static data-flow evidence. For enums and bitmasks, prove
the numeric mapping separately from the field identity. For the auth
scheme, record coverage (which bytes are MACed), key provisioning
(`secrets` semantics), and replay behavior as three separate claims.

For every message type, record numeric type, emitter/consumer roles,
required/optional fields, error/reject behavior, permissions, side
effects, and completion semantics. Never assume all types share header
semantics or that one CLI command is one frame exchange.

Acceptance: the header census reproduces the strawman map or corrects
it with evidence, the TLV map closes tag 2, the secrets leg has proven
results or a reviewed precise blocker, and every unresolved association
remains explicitly unknown.

### D. Schema promotion and consumer check

After C, agree a minimal representation using real frames before
scaling. This track creates `profiles/romon/`: the physical grammar
(raw Ethernet + romon framing) lives in `physical/` per `DESIGN.md`
layering, the profile binds message types, TLV tags, and stream ports
to field tables. Keep the winbox-ipc schema shapes where they fit;
do not build a parallel Markdown spec.

Each promoted field/type needs version scope, role/context, wire
identity (offsets/type/tag/port), encoding, evidence, and confidence.
Include units, sentinels, enum values, defaults, conditions, and
aliases only to the extent established. Record prior wrong beliefs
(including corrected strawman entries) in `revision-history:`.

Use the DESIGN confidence vocabulary literally: a MikroTik manual page
does not make a wire association `documented`; the grawity map does
not make one `documented` either. Repeated live findings can remain
`observed-only`; static derivations can be `inferred`. A public source
must actually name the wire association to justify `documented` for
that association. Evidence strength and workflow status are separate
from this vocabulary.

Output: canonical YAML patches, sanitized committed fixtures, narrow
schema/replay tests, and a small schema-driven consumer demonstration:
decode one captured frame to named fields, show an unknown TLV, a
version mismatch, and the secrets-on redaction behavior. Include
evidence in the demonstration. This is a local consumer check, not a
requirement to implement the centrs transport.

Check artifact tracking explicitly: committed evidence must be small
decoded frame JSON under `proof/` (tracked) or `fixtures/`; never cite
an ignored local-only pcap as the reproducible evidence deliverable.

Acceptance: evidence references resolve, fixtures replay offline,
version and message-type contexts select the correct meanings, and no
codec hardcoded label is the sole reason a schema mapping passes its
test. Run the narrow checks during editing, then `bun run lint:ci`
and `bun run ci` for tooling/schema integration. Update credits when
a new major source is actually drained — the grawity dissector and
the MUM talks qualify when drained, not because this plan mentions
them.

### E. Expand in bounded parallel batches

Begin only after A–D establish the common formats and a successful
pilot. Prioritize the surfaces centrs needs for an `execute` path:
forwarding/data channel, then ping/echo, then the SSH and WinBox-agent
tunnels. Kernel-module internals get explicit blockers unless a
capture demands them.

With four agent slots, use one coordinator and at most three workers:

- Initially: source inventory, harness, and static entry-point
  analysis in parallel. The coordinator reconciles contracts and
  reviews source claims.
- After pilot acceptance: two independent message-family research
  workers and one evidence/replay reviewer. Assign each worker
  disjoint artifacts, exact message/version scope, and its own named
  VMs/ports/configuration. Never share a mutable router pair or have
  concurrent workers edit the shared profile. Workers submit evidence
  and proposed YAML fragments; the coordinator integrates canonical
  edits sequentially.
- At each batch boundary: freeze the candidate list, review
  contradictions, rerun relevant replays, integrate, update coverage,
  and choose the next batch. Use separate version checks to discover
  drift, not silently merge it.

Suggested default bound per worker: one message family, at most ten
candidate fields and one error/reject behavior, two discriminating
experiments per unresolved association before review. An unresolved
result becomes a specific next experiment or blocker; do not repeat
broad negative sweeps. The bound is a review checkpoint, not
permission to call a partial family complete.

Every worker brief must specify inputs/commit, source versions, exact
owned paths and VMs, hypotheses and controls, deliverables, acceptance
checks, mutation/cleanup scope, and stop conditions. Every handoff
reports proven, disproven, unknown, blocked, evidence paths,
verification, and cleanup state. The reviewer challenges
correlated-but-unproven names and reconstructs at least one new
mapping from raw evidence independently of its label. The full
checklists, proof anatomy, reviewer protocol, and budget vocabulary
are fixed below so this plan is self-contained.

#### Proof slice anatomy (fixed)

Two slice kinds: **census/read-only** and **write-leg**; design-only
slices hold leg sheets + report + fragment, no live artifacts.

- Census slice: capture/decode script, `report.yaml`, `fragment.yaml`,
  and `step-*.jsonl` (one per version/family; write-through captures,
  timestamps and secrets redacted).
- Write-leg slice: `leg-*.yaml` (sheet) + `report.yaml` (+
  `report-execution-*.yaml` where the design and execution separate) +
  `control-*.json` (centrs control-plane reads/writes, one per step) +
  `explain-*.json` (offline `centrs explain` pre-validation per string
  sent) + `step-*.jsonl` (captures) + `timing-*.jsonl` (capture-point
  ledgers) + `console-*.txt` (tee'd consoles) + `t0.txt` (epoch).
- Minimal `report.yaml`: `complete`, `date`, `worker`, `leg`,
  `verdict` (one line incl. spend), `spend {approved, spent,
  machines[]}`, `tooling {script, shape, validation}`, `coverage`
  (census: family → captures performed), `proven[]` (P-ids, claim +
  tier), `disproven[]`, `unresolved[]` (U-ids: carried/new/stopped,
  each with a bounded next step), `evidence_paths[]` (repo-rooted),
  `vm_state`, and a tiers note (TIER 1 = committed capture bytes;
  TIER 2 = console-observed, never presented as capture-committed).
  Write legs add `writes[]`, `rejections[]`, `legs[]`, `outcomes`
  evaluation, `cells[]`, `restore`, `cleanup_state`, `budgets_spent`.
- Minimal `fragment.yaml`: `proposals[]` with exact add/amend notes
  plus `evidence_to_attach [{source, ref}]`, and `omits[]` listing
  everything unproven with its U-id. Promotion-shape fragments add
  `fragment_for`, per-target `action`/`lines[]`/`rationale`, and
  `not_proposed[]`.
- Minimal leg sheet (`leg-*.yaml`): `id`, `kind`, `status`,
  `question`, `vm` (names, RouterOS, arch, end state; ports
  re-resolved live, never hardcoded), `tooling` (control via centrs,
  capture via the frozen script, console tee required), `counting_rule`,
  `budget {counted_writes, reboots, itemized}`, `baseline_snapshot`,
  `steps[]` (each with why/stimulus/commands/read-back/expect/
  evidence/writes/fail_action), `stop_conditions[]`, `outcomes[]`
  (exact observable → which models die/survive), `spend_log[]`.
- Step `.jsonl` record shape: one JSON object per line —
  `{seq, direction, capture_point, ts: "redacted", frameHex,
  decode: {ok, entries: [...]}, note}`. Router errors and malformed
  frames are recorded as data, never thrown.

#### Budgets and gates (fixed)

- Spend vocabulary: `Nw+Mr` = N counted writes + M reboots, per leg,
  fixed (e.g. `8w+0r standalone`). Counting: each control add/set = 1w;
  +1 per restore-verify branch; device-rejected commands 0w (rejection
  is data); all captures and native reads 0w; quickchr start/stop 0r.
- No RouterOS write leg without the user's explicit per-leg "yes" in
  this session. Read-only census needs no yes. Each write leg needs a
  stated budget, named VMs/ports, baseline snapshot, restore step, and
  stop conditions BEFORE it runs. Validate any RouterOS command with
  centrs before sending it; treat a rejection as data, not an obstacle
  to route around.
- One worker = one message family, ≤10 candidate fields, ≤1
  error/reject behavior, ≤2 discriminating experiments per unresolved
  field. Never share a mutable VM pair between workers. Disjoint owned
  paths per worker, stated in the brief.
- Workers NEVER edit `profiles/romon/*.yaml`, `physical/*`,
  READMEs, or `GLOSSARY.txt` — they submit evidence plus proposed YAML
  fragments under `work/2026-11-romon/proof/<slice>/`. The coordinator
  integrates canonical edits sequentially, one slice at a time.

#### Reviewer protocol (fixed, blind)

- The reviewer owns exactly one dir (`proof/<phase>-reviewer/`),
  touches nothing else, makes no canonical edits, and stays offline
  (no VMs, no RouterOS contact; Rosetta read-only with hash
  re-verified against `source-inventory.yaml`).
- Strict blind order: write all reconstructions BEFORE any read of
  proposer reports/fragments/leg-sheets (order auditable in the
  session tool-call log; attestation recorded).
- Reconstructions use only raw step/control/timing files + the frozen
  tool script + prior-phase evidence + decode rules; rebuild each
  claim independently, with programmatic diffs where a claim asserts
  byte equality.
- Then unblind: score every claim (`agree` / `agree-honest-scope` /
  `discrepancy-*` / `note-…`) with a concrete `basis` citing raw
  record + seq/line. Verify every fragment quote resolves verbatim in
  the current canonical YAML. Record `not_verifiable_from_raw`
  (operational claims, TIER 2 values, future-leg outcomes) — standard,
  not scored against. The coordinator reconciles discrepancies before
  promotion.

## Coverage and phase completion

Track version-scoped wire tuples, not percentages of CLI counts:

- Candidate message types and which are observable with the tested
  packages/topologies.
- Header fields and TLV tags observed, named with evidence, still
  unknown, and blocked; report newly discovered tags as denominator
  growth.
- Auth-scheme sub-claims (coverage, key provisioning, replay) proven
  or blocked, separately.
- Stream/tunnel parameters identified, tested, and blocked.
- CLI aliases linked, split across fields, or unmatched, as a separate
  metric.
- Evidence replay pass rate and version differences, with explicit
  counts of omitted/incomplete captures. Empty topologies do not
  establish completeness.

The first phase is complete when A–D pass for the pilot slice and the
forwarding task has a proven result or a reviewed precise blocker,
with executable follow-up work in E. A message-family batch is
complete only when every observed field and selected source candidate
is classified, every claimed mapping has evidence, and remaining gaps
have bounded next steps. Neither milestone means that all RoMON bytes
have been enumerated.

## Ready-to-start assignment

R0 (source harvest + static recon + this plan) is done. Start A and B
concurrently, plus static entry-point analysis (ingress dispatch,
HMAC path, discover-response builder) limited to disassembly — no
broad live captures yet. The first integration checkpoint is the
source ledger and offline harness tests. Then execute the C pilot on a
disposable 7.25 pair, promote through D, and use the measured results
to select E's first two message families.

## Phase R status and orchestrator handoff (2026-11-02)

Status at this revision: R0 done (harvest S1–S10 + negatives N1–N6,
static recon of both binaries, this plan). Queued untouched: A/B
startup, the C pilot (R1–R4), and E families (R5–R9). No canonical
profile exists yet; no VM has been touched by this track.

Carried blockers and known opens at this revision:

- R0 static tables (strings/imports/anchors) live in subagent scratch
  (`/tmp`, ephemeral). The first static worker re-extracts and
  re-derives them; entry-point addresses in the recon report are leads,
  not cited evidence.
- Grawity map open items: 24-byte auth field layout, missing TLV tag 2,
  data-subheader flag/type byte values, MUM US15 video untranscribed,
  GitHub code search unauthenticated.
- Live legs are sequenced after the winbox-ipc probe track lands
  (see boundaries); starting one early needs explicit user approval.
- `romon.ko` kernel-module surface is an unanalyzed follow-up.

### Durable handoff rule

Session state, chat history, and subagent result references do not
survive a session boundary. Files and git do. Before ending any
coordinator session — and early, if context runs low — write or update
`work/2026-11-romon/handoff.yaml` with:

- HEAD SHA and `git status` state.
- Slices done, in progress, and queued.
- Proven, disproven, unknown, and blocked items per slice.
- Evidence paths for every claim.
- Budgets approved versus spent (counted writes and reboots), per leg.
- VM state: named VMs stopped or running, and whether every leg's
  baseline was restored.
- The exact next action, specific enough for a fresh coordinator.
- The branch the work is on.

Then commit and push: stage the track's files (plan, handoff,
proof dirs, fixtures, tests, canonical YAML), commit with a message
naming the phase/slice and outcome, and push to the branch so the
successor starts from pushed state. Never end a session with a
written-but-not-pushed handoff — a handoff that is not pushed is an
incomplete handoff. If push fails (network, auth, hook rejection), stop and
report; do not rebase, force-push, or rewrite history to get it out.

A successor coordinator starts by reading that file, the HEAD SHA it
names, and this plan — not prior chat. If "what was spent against
which budget, and are the VMs restored" cannot be answered from
`handoff.yaml` plus the per-leg control files alone, the handoff is
incomplete.

### Orchestrator prompt (copy verbatim, update the SHA)

```text
You are the coordinator for m2ir RoMON discovery, starting at commit
53649dc (verify: git log --oneline -1, git status clean). Read AGENTS.md,
README.md, DESIGN.md, llms.txt, .github/instructions/ for every path you
touch, and work/2026-11-romon/romon-discovery-plan.md (including the
handoff rule) plus work/2026-11-romon/handoff.yaml before assigning
anything.

Model/role split: you coordinate and integrate; up to 3 worker subagents
do bounded slices. Workers NEVER edit profiles/romon/*.yaml,
physical/*, README.md files, or GLOSSARY.txt - they submit evidence
plus proposed YAML fragments as files under
work/2026-11-romon/proof/<slice>/ plus a fragment file. You alone
integrate canonical edits, sequentially, one slice at a time.

Hard gates:
- No RouterOS write leg without the user's explicit per-leg "yes" in
  this session. Read-only census needs no yes. Each write leg needs a
  stated budget (counted writes + reboots), named VMs/ports, baseline
  snapshot, restore step, and stop conditions BEFORE it runs. Validate
  any RouterOS command with centrs before sending it; treat a rejection
  as data, not an obstacle to route around.
- Live capture legs are sequenced after the winbox-ipc probe track
  lands; starting one early needs explicit user approval in this
  session. Static and source work need no such approval.
- One worker = one message family, <=10 candidate fields, <=1
  error/reject behavior, <=2 discriminating experiments per unresolved
  field.
- Never share a mutable VM pair between workers. Disjoint owned paths
  per worker, stated in the brief.
- RoMON secrets are auth material: never in commands, chat, or
  committed bytes. Secrets-on captures are redacted derived fixtures.

Sequence:
1. S0 (you, no subagents): verify R0 (re-run the Rosetta romon counts
   and one binary hash), freeze the A/B contracts and the C pilot
   candidate list with budgets. Report before dispatching.
2. Parallel workers: (a) A: source inventory generation + candidates
   ledger for R1-R3; (b) B: ether capture harness + codec skeleton
   against the grawity map, offline tests only; (c) static: ingress
   dispatch + HMAC path disassembly pass on the 7.25 binary, entry
   points re-derived. Each worker returns {complete, evidence[],
   unresolved[]} and writes its full report to its proof/ directory -
   chat text is not the record.
3. Reviewer worker (fresh context): independently reconstruct one new
   mapping per family from raw evidence, without reading the
   proposer's labels. Report agreement or the exact discrepancy.
4. You: reconcile, then STOP and present any write-leg sheets for the
   user's per-leg yes. Do not execute writes on a general go-ahead.
5. After any approved legs: integrate fragments into profiles/romon/,
   add replay fixtures + tests, update counts and GLOSSARY.txt, run
   bun run test and bun run lint:ci (baseline at 53649dc: 407/0 green
   and lint:ci green - flag any lint error as yours).

Handoff rule: before ending any session, write
work/2026-11-romon/handoff.yaml per the durable handoff rule in the
plan, then commit and push the track's files (message names the
phase/slice and outcome). If context runs low, write the handoff and
push early rather than finishing a slice - a pushed handoff beats a
completed slice nobody can resume.
```

### Replacement orchestrator prompt (compact, for context pressure)

When the outgoing coordinator is under context pressure, it hands off
with this instead of the full prompt above. Same authority, less
preamble — the plan carries the details.

```text
You are the replacement coordinator for m2ir RoMON discovery. The
outgoing coordinator pushed a handoff: run git pull, read
work/2026-11-romon/handoff.yaml (HEAD, branch, queued slices,
unresolved items, budgets, VM state, next_action) and
work/2026-11-romon/romon-discovery-plan.md (gates, budgets, reviewer
protocol, handoff rule), verify git log --oneline -1 matches the
handoff, then continue exactly at next_action.

Standing rules (full text in the plan): you coordinate and integrate,
up to 3 bounded workers; workers never edit canonical YAML; no write
leg without a fresh per-leg "yes" obtained in YOUR session (prior
approvals do not carry over); live legs stay sequenced after the
winbox-ipc probe track unless the user approves otherwise; secrets
never in commands, chat, or committed bytes. End every session with a
written handoff.yaml, commit, and push. If context runs low, hand off
early with this same prompt.
```

### Slice queue at this revision

- `R0` — source harvest + static recon + this plan. Done, 0w+0r.
- `A/B-startup` — inventory generation, candidate ledger, harness
  skeleton, static entry-point pass. No gate beyond the standing
  read-only/static rules.
- `R1` — frame-header census (read-only, 2-VM pair). Needs the live-leg
  sequencing gate.
- `R2` — discover/discover-response TLV census (read-only). Same gate.
- `R3` — secrets/MD5 discrimination (design + low-write legs under a
  fresh per-leg yes). Same gate plus the secrets handling rule.
- `R4` — pilot forwarding observation (3-VM chain) or a reviewed
  precise blocker. Same gate.
- `R5` — ping/echo family census. Phase E.
- `R6` — stream-engine census (port open/close, TCP-like behavior).
  Phase E.
- `R7` — SSH-over-RoMON tunnel mapping. Phase E.
- `R8` — WinBox-agent relay mapping (needs CDB holdings + agent
  behavior captures). Phase E.
- `R9` — full promotion + consumer check. Phase E.
