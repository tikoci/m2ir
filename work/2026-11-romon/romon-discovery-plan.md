# RoMON protocol discovery — execution plan

<!-- cspell:ignore llms cliref syscap unsquashfs grawity genl uclibc hmac romondisco wayback getall tlv tcode ECF unanalyzed unk dport dfref romonport PORTOPEN PORTCLOSE pcaps unblind untranscribed oneline tik4net Rustbox mepty RMACADDR BUNDLEID npk NPKs objdump danikf Wbox afrizal -->

Status: R0.1 revision (2026-12-29) of the plan written on 2026-11-02 at
`53649dc`. R0 was a public-source harvest and static recon of the
`romon` binary. R0.1 adds tik4net as a reference implementation, a
static reading of `mproxy` and the WinBox 4 client, the consumer
direction below, and issues #24, #25 and #26. This is research
planning, not a protocol specification or a claim of completed mapping.

Canonical results go to:

- `profiles/winbox-ipc/`: the agent relay and the terminal (M2 messages);
- `profiles/winbox-cdb/`: what saved RoMON entries mean;
- a new `physical/` grammar plus `profiles/romon/`: the raw overlay
  (raw Ethernet, not `nv-message`).

## Why this track exists

`tikoci/centrs` lists `romon` as an `execute` transport
(`implemented: false`). The direction (user, 2026-12-29) is a lean, not
yet a decision: centrs follows the WinBox CDB. A saved record that names
a RoMON agent, or `--via romon`, reaches the target through the agent's
**WinBox relay**, so centrs gains native WinBox support as part of
RoMON. `/tool/romon/ssh` is grounded as a reference and an oracle
(#26), not as the planned route.

centrs does nothing for RoMON until this plan's grounding is complete
(see *Consumer gate*). Complete means the relay, the terminal,
`/tool/romon/ssh`, the CDB meaning and the raw overlay itself: header,
discovery, secrets, forwarding, ping, the stream engine that carries the
relay, and the SSH stream. The overlay is in the gate because the relay's
failures, timing and session costs come from the stream engine under it,
and a client that sees only the M2 side cannot explain them.

## Tracks

| Track | Issue | Grounds | Lands in | Slices |
| --- | --- | --- | --- | --- |
| W, WinBox relay | #24 | command 2001, `[2, link, …]` routing, failures, link lifetime, CDB meaning | `profiles/winbox-ipc/`, `profiles/winbox-cdb/` | W1–W6 |
| T, terminal | #25 | mepty login, data, flow control, close | `profiles/winbox-ipc/` | T1, then W5 |
| S, `/tool/romon/ssh` | #26 | the agent's SSH relay, as a reference | proof records; wire facts to `profiles/romon/` | S1 |
| O, overlay | this plan | header, discovery, secrets, forwarding, ping, stream engine, SSH stream | `physical/` + `profiles/romon/` | R1–R7 |

The tracks share one lab and one capture pipeline. Every relay or SSH
capture is also overlay evidence: W and S legs record both ends of the
link, and R6/R7 read those captures before running legs of their own.

## Pinned version decisions (R0.1, 2026-12-29)

- Primary lab version is **7.25.3** (x86 CHR, current stable). R0
  pinned 7.25 to match the winbox-ipc extracts, but that image has left
  the quickchr cache; R0.1 hashed the 7.25.3 `mproxy`, `romon` and
  `mepty` instead (`source-inventory.yaml`, `static_recon_r01`).
- Drift check on **7.26** (7.26rc4 today; the release once it ships)
  after the pilot passes. Record build and channel.
- **6.49.23** as a target and a regression check, not a per-slice
  blocker. R0 found the 6.49.23 and 7.25 `romon` binaries statically
  similar: about 95% of v6 log strings kept verbatim, all 52 `ECF`
  assert predicates identical, `.text` 1% larger. That is static
  similarity, not wire compatibility, which stays unverified until
  version-scoped captures show it. R0.1 found the 6.49.23 and 7.25.3
  `mproxy` handling command 2001 the same way, statically.
- tik4net's results come from 7.24.x agents. Re-run on 7.24.8
  (long-term) only where a 7.25.3 result differs from tik4net's.
- `manual.mikrotik.com` RoMON pages read as version 7.26 unless noted.

## Outcome and boundaries

Make the schema useful to a client that reaches a RoMON target through
an agent, and to `centrs explain`:

- **Relay.** Given a version and a decoded M2 message, explain command
  2001, the link-routed paths and every error, with evidence. Given a
  goal (open a link, read, run a command, end), list the messages that
  do it and what each costs on both routers.
- **Overlay.** Given a version, a captured frame and an offset, explain
  the header, message type, route elements, TLV tags and stream
  parameters, with evidence. Answer the reverse question too: which
  frames implement discover, ping, and the streams that carry the
  WinBox and SSH relays.

CLI names are aliases and experimental controls, not the identity of
the protocol.

The first deliverables are the lab (a CHR pair with host-side capture),
a link opened by m2ir's own native client, and the overlay header and
discovery census from the same captures. Later batches extend them
without redoing the tooling or repeating negative results. #25 reopens
the WinBox terminal; the parked winbox-ipc hardware, `134` and license
work stay parked.

The winbox-ipc probe track that live legs were sequenced after has
landed (winbox-attributes Phase K, jg-descriptors #14). Live legs here
are unblocked. An approval-free write needs a live match on a
`lab.machines` record (name and quickchr `createdAt`); any other router
needs the user's explicit yes for that leg in the current session (see
*Budgets and gates*).

Read `README.md`, `DESIGN.md`, `llms.txt`, the WinBox profile guide, and
applicable `.github/instructions/` first. Then read the source inventory
(`source-inventory.yaml` in this directory) and issues #24–#26. Harvest
notes and reference implementations contain unconfirmed third-party
claims; the schema outranks them.

## Source strategy

Use four complementary sources, preserving disagreements:

- **Docs and CLI reference:** menu paths, argument names, defaults,
  enums, changelogs, and the documented behavior envelope (EtherType,
  multicast MAC, secrets rotation, port cost/forbid, discover columns,
  the managed-list requirement for WinBox). These define useful
  experiments, not wire identities.
- **Reference implementations:** tik4net's agent relay and its
  `/tool/romon/ssh` client, measured by its author against real routers
  but not run here. Its claims are candidates; our captures promote
  them. Restate facts in our own words: its code, tables and prose are
  Apache-2.0, not CC0.
- **Implementation evidence:** the `romon` and `mproxy` userland
  binaries (6.49.23 and 7.25.3 hashed), the WinBox 4 client, the
  `romon.ko` kernel module (unanalyzed follow-up), and the grawity
  out-of-tree dissector as a strawman map. Tie every address to a
  binary hash, architecture, and exact version.
- **Live observations:** exact frames on disposable CHR pairs and
  chains, captured host-side, and decrypted M2 transcripts from m2ir's
  own clients. These prove what crosses each layer; CLI/REST
  observations independently check the resulting state.

grawity's dissector and tik4net's notes are evidence, not canon — the
same rule as Kaitai in `DESIGN.md` §2. When either disagrees with a
capture, the capture wins and the disagreement is recorded in
`revision-history:`.

### What the harvest established (R0)

Full citations in `source-inventory.yaml` (S1–S10, N1–N6). Essentials:

- Frames are raw Ethernet with EtherType `0x88bf`, independent of
  L2/L3 configuration. `01:80:c2:00:88:bf` is the RoMON multicast
  address; the manual's own capture example shows unicast destinations
  too, so destination addressing is per message type (R1). No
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
  TLV tags `{1=Route, 3=Identity, 5=Board}`, tag 4 a 4-byte version;
  tag 2 unmapped. Data sub-header is TCP-like with dport 3 → SSH and
  dport 4 → WinBox. Open: the 24-byte auth field layout (MD5 is 16 B),
  flag/type byte values, missing tag 2.
- grawity's two files differ from each other. The Lua dissector reads
  the layout above and adds a route section by type: types 1 and 2 have
  2 + 4 bytes before the links, type 3 has 4, types 4 and 5 have none.
  `rom.txt` reads a u16 `pkt_type`, a u16 frame length that includes the
  Ethernet header, then the two IDs. Its summary leaves out the 24-byte
  field, but its own sample frames have it (corrected in A/B). It puts 6
  zero bytes before the links for types 1 and 2 and 4 for type 3, calls
  type 2 a unicast reply, and lists data ports 1 = ping, 3 = SSH,
  4 = WinBox. R1's ledger keeps each variant as its own candidate.
- R0 found no upstream Wireshark dissector and no open-source RoMON
  speaker. R0.1 corrects the first (below); the second still holds for
  the overlay.
- Rosetta (read-only, `ros-help-0.12.0.db`, schema 12; that release is
  no longer installed): 15 `cliref` entries (5 romon paths × 3 manual
  versions), 108 romon fields, 127 romon command paths, 7
  category=romon changelog notes (still 7 in 0.12.2).

### What static recon established (R0)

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

### What R0.1 added (2026-12-29)

Citations and hashes in `source-inventory.yaml` (S11–S16,
`static_recon_r01`). Everything here is a candidate until a capture or
replay promotes it.

- **tik4net** (`danikf/tik4net` at `200155f`, Apache-2.0) implements the
  WinBox relay: command 2001 to `[2]` with the target's RoMON ID, user
  and password returns a link id, and messages for the target use
  `SYS_TO=[2, link, …]`. Its notes cover connect failures, links that
  never answer, a link that stayed up through 150 s idle, the close
  paths it tried (none ended a link before the agent's reap), the 100
  WinBox/Dude session limit it measured on 7.24.x agents with dead links
  holding slots, the `/tool/romon/ssh` relay typed on the agent's
  console, and the terminal's byte-acknowledgement window. Each is a
  candidate scoped to the versions and durations it tested. Its header note disagrees
  with grawity on type numbering (tik4net: 1 = hello to the multicast
  address; grawity: 5 = Hello, 1 = Discover). R1 settles it.
- **`mproxy`, static** (6.49.23 and 7.25.3): command 2001 is named
  `CMD_ROMON_CONNECT`. It is registered with policy mask `0x10000` (the
  `romon` bit) and reads raw key 4 plus strings 7 and 8 and bool 6.
  `mproxy` then asks `[127,3]` for a stream to the target's port 4 (6 s
  wait) and gets a file descriptor back (`0xFF0015`). `[127]` holds the
  RoMON handlers tik4net maps (`[127,1]`, `[127,2]`, `[127,4]`); `[127,3]`
  is in no `.jg` window, and this is the first use found for it. Apart
  from 2001 and 1001, `mproxy`'s own command handler passes every
  command to the generic one, so there is no private close command to
  find.
- **WinBox 4.5 for macOS, static:** a typed key-name table that names
  `0xFF0017` (raw) `SYS_RMACADDR`, `0xFF0018` `SYS_ROMON`, `0xFF001C`
  `SYS_TRACE`, `0xFF001E` `SYS_BUNDLEID` and the u32 `0xFF0012`
  `SYS_CREDITS`; RoMON strings such as "RoMON Agent doesn't exist"; and
  `WinBoxConnection::loginRomon` and `WboxGlobal::getRomonAgentModel`.
  The client looks the agent up in its saved list.
- **Upstream Wireshark** has had `packet-romon.c` since 2025-12-08. It
  names the EtherType and decodes no fields.
- **Authenticated GitHub code search** (R0's N6) found no other
  implementation of the overlay or the relay. `afrizal1211/Rustbox`
  has two raw RoMON codecs that disagree with each other and with the
  grawity and tik4net header notes; its router tests run
  `/tool/romon/discover` over the API, and nothing at the pinned commit
  tests the raw codecs against a router or a capture. It is recorded as
  low-trust so nobody mistakes it for a second source.

### Existing work to reuse

- `work/2026-10-chr-extraction/ws3c/`: EC-SRP5 login, session crypto
  and the M2 codec. The native relay client builds on it; the overlay
  codec does not (different grammar), but the capture discipline
  (lossless bytes, direction, correlation, redaction) transfers.
- `work/2026-11-jg-descriptors/winbox4/`: the decrypting WinBox proxy
  (`proxy.ts`, `srp-server.ts`) for W6. It needs two fixes first: it
  logs plaintext and assumes that holds no credentials, but 2001 carries
  the target's password; and it accepts only 7.25 and 7.26beta4.
- quickchr 0.10 `socket::<name>` links with `capture=on|off` and
  `capture-dir=`: a host-side pcap per NIC per start, through QEMU's
  `filter-dump`, with no root (quickchr `MANUAL.md`, Packet capture).
- `profiles/winbox-cdb/` and `fixtures/winbox-cdb/samples.json` (on
  `main` since #22 and #23): two unencrypted RoMON samples and one
  encrypted one. A RoMON entry is one with a non-empty `ROMON_AGENT`
  (key 11), not a record type. centrs `src/data/winbox-cdb.ts` keeps
  `romonAgent`; centrs #736 (merged 2026-12-27) dropped its
  `romonNeighbor` 7 and `romonTarget` 8 record types after #22 and #23
  showed those numbers are row ids.
- `src/tooling/` schema adapters and `src/schema/m2ir.schema.json`
  conventions for the promotion package (D). Passing YAML lint does not
  establish wire-mapping correctness.
- This track's own `proof/` anatomy, brief/handoff checklists, reviewer
  protocol, and budget vocabulary are ported from the winbox-attributes
  track and restated under package E so workers need no other plan.

## Lab shape

- Two quickchr CHRs on 7.25.3, created by this track: an agent and a
  target, with names that start with `romon-` and are stated in each
  leg sheet. Ownership is recorded, not inferred from the name: when
  this track creates a machine, `handoff.yaml` `lab.machines[]` records
  its name and quickchr's `createdAt`. If a machine with the chosen
  name already exists before creation, stop; never adopt it. Before an
  approval-free write, the machine's name and `createdAt` must match a
  record. Any other router (real hardware, or a quickchr machine this
  track did not create) is written only after the user's explicit
  per-leg yes (*Budgets and gates*) and is never added to
  `lab.machines`. Both track-created lab CHRs keep their quickchr
  management NICs for control (centrs) and observation
  (`/user/active`). User-mode NICs
  share no L2, so RoMON reaches the target only over the link.
- One `socket::<link>` between them, created with `capture=on` and a
  `capture-dir` outside the repo on both ends, so every frame is
  recorded at both NICs.
- RoMON enabled on both. The baseline snapshot records `/tool/romon`,
  `/tool/romon/port`, `/system/device-mode` (RoMON allowed) and
  `/user/active` on both routers.
- Throwaway lab users per role: an agent user with and without the
  `romon` policy, target users with and without `winbox` and `ssh`.
  Credentials live in a local file outside the repo and never appear in
  argv, chat or committed bytes.
- A third CHR only for forwarding (R4) and the multi-hop relay.
- Every relay transcript is redacted before it is written: keys 7 and 8
  of command 2001, and any other credential-bearing field. Committed M2
  records hold the decoded, redacted message only: no `frameHex`, no
  original plaintext bytes, and no hash of them.
- Before anything a leg wrote is staged, a check scans every file it
  wrote (`.jsonl`, `.json`, `.yaml`, console tees, timing ledgers) for
  each lab credential and RoMON secret, as text, hex and base64. A hit
  stops the leg. Raw pcaps and raw transcripts live in a `capture-dir`
  outside the repo; `.gitignore` also ignores `work/**/*.pcap` and
  `work/**/*.pcapng`.

## Work packages and dependency gates

All new tooling uses Bun/TypeScript. Keep experimental tooling and
candidate records in this directory; promote reusable validated tooling
to `src/` with tests when its interface settles. The names below are
planned artifacts, not commands that exist today.

### A. Inventory and candidate ledger

Inputs: local Rosetta database, harvested public sources, tik4net's
notes, the grawity strawman map, static recon tables, and (later)
captured frames and transcripts.

1. Open the current Rosetta database (`~/.rosetta/ros-help-<release>.db`;
   R0 used 0.12.0, no longer installed) read-only using `bun:sqlite`.
   Record the release actually queried, database hash, schema metadata,
   source URLs, source version, and query text. Database
   filename/version is not the RouterOS version. Re-verify the R0
   counts (15 entries, 108 fields, 7 changelog notes) with the
   extraction queries below before trusting them in a new session.
2. Export a bounded candidate inventory for the pilot message families.
   Keep version trees separate; deduplicate aliases without discarding
   source records. Do not copy the database or bulk vendor prose into
   the CC0 schema; retain concise facts and precise citations.
3. Reconstruct candidate wire tuples from strawman + static + captures,
   and candidate relay claims from tik4net §4–§6 and the R0.1 static
   leads, one ledger row per claim. Keep unknown fields, unmapped tags,
   and unsupported representations visible. Third-party maps seed
   hypotheses; only captures, replays and disassembly promote them.
4. Join by version/menu/behavior only to suggest experiments. Never
   join by spelling, ordinal position, similar values, or CLI type and
   declare the resulting numeric mapping proven.

Output: a generated `rosetta-inventory.yaml` (provenance and counts)
and `candidates.yaml`, with reproducible extraction commands and
counts. `source-inventory.yaml` is the hand seed (R0/R0.1 record) and
no tool writes it. `work/2026-11-winbox-attributes/rosetta-extract.ts`
is a reference only: it regenerates `source-inventory.yaml` and
`candidates.yaml` in its output directory with WinBox-specific queries,
so A adapts a copy rather than pointing it here.
Keep a separate status for each claim: candidate, observed,
discriminated, corroborated, promoted, contradicted, or blocked. This
workflow status does not replace schema `confidence:`.

Minimum ledger identity: exact RouterOS version/build, architecture,
package set, layer (overlay frame or M2 message), frame role
(header/route/TLV/stream) or M2 path and command, byte offset and width
or key and type, message type, TLV tag or stream port where applicable,
and encoding. Fields with the same number in different message types
are different records. Record CLI aliases as zero-or-more links.

Acceptance: the inventory can be regenerated; every pilot candidate has
a source and scope; unmapped CLI metadata is distinguishable from
unmapped wire fields; there is no fabricated global coverage
denominator.

Pilot Rosetta queries (read-only). The changelog query ran on 0.12.2
and returned 7 rows; the `cliref` query is the winbox-track precedent,
not yet executed against romon paths, so re-verify its schema first:

```sql
SELECT p.manual_version, e.source_path, e.source_type, count(*) AS fields
FROM cliref_fields f
JOIN cliref_entries e ON e.id = f.entry_id
JOIN cliref_pages p ON p.id = e.page_id
WHERE e.source_path LIKE 'tool/romon%'
GROUP BY p.manual_version, e.source_path, e.source_type;

SELECT version, description FROM changelogs WHERE category = 'romon';
```

### B. Build the harness

Build this alongside A, then freeze a small shared interface before
fan-out. The harness needs:

- A lossless capture layer for exact frames: read quickchr's per-NIC
  pcaps, keep full L2 bytes, direction relative to each VM, capture
  point, timestamps, and decode errors. Capture host-side, never on the
  sending router alone — the on-router sniffer is blind to received
  RoMON frames. Preserve unknown bytes, ordering, and repeats.
- An overlay codec: decode per the hypothesized grammar with
  schema-derived names and numeric fallback. Load the actual canonical
  YAML once D exists; report disagreement and absent coverage without
  mutating the schema. An unknown message type or TLV tag with unknown
  length must stop parsing explicitly while retaining the original
  frame; never skip an invented length to fit a candidate.
- A native relay client on `ws3c`: log in to the agent, read `[127,2]`,
  send 2001, route `[2, link, …]`, and record every message decoded
  with credentials redacted before anything is written. Fields are set
  explicitly per experiment so a replay can drop or retype one at a
  time.
- A terminal client for #25 (login, data with the byte counter, close),
  usable directly and through the relay.
- The decrypting proxy fixes (above), with a test that a captured 2001
  request never reaches the log with its password.
- Scripts that build the two-VM lab (see *Lab shape*) and a documented
  three-VM chain for forwarding work; they first run in L0. Each worker gets disjoint named VMs/ports; never
  share a mutable pair of routers between workers. Use centrs for
  validated CLI/REST control operations; experiment traffic stays in
  this native harness.
- An experiment runner: baseline, controlled mutation, observation,
  reversal, cleanup verification, and resumable results. Stop a slice
  if cleanup fails or capture output becomes incomplete.
- Explicit target/version checks and mutation opt-in limited to this
  track's recorded CHRs (*Lab shape*), or to a router the user approved
  for that leg. Pin quickchr and its invocation contract;
  read quickchr/centrs skills at execution time.

Credential and artifact boundary: RoMON secrets and lab passwords are
the auth material under study. Captures taken with secrets enabled are
handled like auth material: secrets stay local, never command-line
literals or committed bytes; committed fixtures use secrets-disabled
captures or redacted auth fields labeled as derived, never as original
bytes. Relay transcripts follow the same rule for keys 7 and 8. Raw
pcaps and raw transcripts stay local with hashes recorded; committed
evidence is small decoded JSON (tracked under
`work/**/proof/**/*.json`, already allowed by `.gitignore`). Raw
binary/extraction trees stay outside the repo as instructed by the CHR
research README.

Output (offline; this is what A/B-startup lands): capture/codec
modules, the relay and terminal clients, the lab scripts, the
redaction check, the proxy fixes, and offline tests. Local external
dependencies must be documented; do not require Ghidra or running CHR
for ordinary CI. The live checks belong to the pilot (C).

Acceptance (offline, before the pilot):

- Known independent fixtures validate the ether header, length
  handling, route elements, TLV framing, and stream sub-header,
  including negative length/bounds cases. Expected bytes are not
  generated solely by the codec under test.
- The relay client's routing and redaction, and the redaction check,
  pass offline tests built from hand-written M2 vectors, including a
  vector whose password appears in hex and base64.

### C. Pilot: lab, first link, header and discovery

Start on **7.25.3**. After the pilot passes, repeat on **7.26** and
with a **6.49.23** target, and record build/channel explicitly. Static
similarity between versions is a reason to expect small drift, not
evidence of wire compatibility.

Pilot order:

1. **L0, lab bring-up** (write leg, own CHRs): the pair and link from *Lab
   shape*, RoMON enabled, lab users created, baseline snapshot taken.
   Restore is destroying the VMs.
2. **W1, open a link:** the native client logs in to the agent, reads
   `[127,2]`, sends 2001 and reads `[13,4]` through the link. Then a
   drop-one replay: keys 4, 6, 7 and 8 each removed or retyped in
   turn, and the agent login with and without `+r`. Then replay the
   proposed reduced request itself, plus pairwise drops where two
   fields could stand in for each other. Both NICs captured
   throughout.
3. **R1, header census:** from W1's captures plus a quiet period of
   hello/discover traffic, ground every header byte against both
   strawman maps (type/length/auth/src/dst/route-prefix). Settle the
   type numbering and the 24-byte hash field with secrets disabled.
4. **R2, discovery TLVs:** drive `/tool/romon/discover`, map tags
   1/3/4/5, and close the missing tag 2 (present-and-named,
   present-but-opaque, or absent-on-the-wire).

For each writable/mutable candidate, run this experiment sequence:

1. Record initial CLI/native state on both VMs and two unchanged
   captures to identify volatile fields; identify peers by stable
   RoMON ID, not capture order.
2. Change one property through the independent control interface
   (enable, id, secrets, port cost/forbid, a user's policy, a service),
   choosing distinctive values A and B; collect complete captures
   after each.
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

For every message type, on either layer, record numeric type,
emitter/consumer roles, required/optional fields, error/reject
behavior, permissions, side effects, and completion semantics. Never
assume all types share header semantics or that one CLI command is one
frame exchange.

Acceptance:

- L0: the pair discovers each other; the same exchange recorded at both
  NICs shows both directions; a sniffer-blindness control (on-router
  capture missing rx) is on record once, then relied upon; cleanup and
  the capture manifest succeed.
- W1: a link opens with a reduced field set that was itself replayed
  successfully; any minimality claim names the combinations tested.
- R1 reproduces or corrects each strawman variant with evidence; R2
  closes tag 2 or records a precise blocker.
- Every unresolved association remains explicitly unknown.

### D. Pilot promotion and consumer check

D promotes what the pilot proved (L0, W1, R1, R2) and fixes the
representation before scaling. Each E batch then promotes its own
results at its batch boundary under the same rules. The targets, across
D and E:

- **Relay:** command 2001, its fields and errors in
  `profiles/winbox-ipc/mproxy.yaml`; the `[127,*]` handlers in
  `gui-handlers.yaml`; the WinBox 4 key names as aliases in
  `sys-keys.yaml`.
- **Terminal:** the mepty messages in `commands.yaml`.
- **CDB:** target versus agent entries and the credential lookup in
  `profiles/winbox-cdb/profile.yaml`.
- **Overlay:** a new `profiles/romon/`. The physical grammar (raw
  Ethernet + romon framing) lives in `physical/` per `DESIGN.md`
  layering; the profile binds message types, TLV tags, and stream ports
  to field tables.

Keep the winbox-ipc schema shapes where they fit; do not build a
parallel Markdown spec.

Each promoted field/type needs version scope, role/context, wire
identity (offsets/type/tag/port or key/type), encoding, evidence, and
confidence. Include units, sentinels, enum values, defaults,
conditions, and aliases only to the extent established. Record prior
wrong beliefs (including corrected strawman and tik4net entries) in
`revision-history:`.

Use the DESIGN confidence vocabulary literally: a MikroTik manual page
does not make a wire association `documented`; neither does the grawity
map or tik4net. Repeated live findings can remain `observed-only`;
static derivations can be `inferred`. A public source must actually
name the wire association to justify `documented` for that association.
Evidence strength and workflow status are separate from this
vocabulary.

Output: canonical YAML patches, sanitized committed fixtures, narrow
schema/replay tests, and a small schema-driven consumer demonstration:
decode one relayed M2 exchange and one captured frame to named fields,
show an unknown TLV, a version mismatch, and the redaction of secrets
and relay credentials. Include evidence in the demonstration. This is a
local consumer check, not a requirement to implement the centrs
transport.

Check artifact tracking explicitly: committed evidence must be small
decoded JSON under `proof/` (tracked) or `fixtures/`; never cite an
ignored local-only pcap or transcript as the reproducible evidence
deliverable.

Acceptance: evidence references resolve, fixtures replay offline,
version and message-type contexts select the correct meanings, and no
codec hardcoded label is the sole reason a schema mapping passes its
test. Run the narrow checks during editing, then `bun run lint:ci`
and `bun run ci` for tooling/schema integration. Update credits when
a new major source is actually drained — tik4net, the grawity dissector
and the MUM talks qualify when drained, not because this plan mentions
them.

### E. Expand in bounded parallel batches

Begin only after A–D establish the common formats and the pilot is
promoted. Order the batches by what centrs's route depends on: the relay
(W2–W4), the terminal (T1, then W5), WinBox 4 and the CDB (W6), the SSH
reference (S1), then the rest of the overlay (R3–R7). Kernel-module
internals get explicit blockers unless a capture demands them.

With four agent slots, use one coordinator and at most three workers:

- Initially: source inventory, harness, and static entry-point
  analysis in parallel. The coordinator reconciles contracts and
  reviews source claims.
- After pilot acceptance: two independent research workers and one
  evidence/replay reviewer. Assign each worker disjoint artifacts,
  exact message/version scope, and its own named VMs/ports/
  configuration. Never share a mutable router pair or have concurrent
  workers edit the shared profile. Workers submit evidence and proposed
  YAML fragments; the coordinator integrates canonical edits
  sequentially.
- At each batch boundary: freeze the candidate list, review
  contradictions, rerun relevant replays, integrate, update coverage,
  and choose the next batch. Use separate version checks to discover
  drift, not silently merge it.

Suggested default bound per worker: one slice, at most ten candidate
fields and one error/reject behavior, two discriminating experiments
per unresolved association before review. W3 (failures) is the
exception: one case per leg, each case its own bounded experiment. An
unresolved result becomes a specific next experiment or blocker; do not
repeat broad negative sweeps. The bound is a review checkpoint, not
permission to call a partial family complete.

W4 fills the agent's WinBox session slots on purpose (100 on
tik4net's 7.24.x agents; the 7.25.3 limit is W4's hypothesis to check).
Run it only on this track's own recorded CHRs, never on a router anyone
else uses, and state its session budget in the leg sheet.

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
  sent) + `step-*.jsonl` (captures and decoded M2 transcripts) +
  `timing-*.jsonl` (capture-point ledgers) + `console-*.txt` (tee'd
  consoles) + `t0.txt` (epoch).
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
  `question`, `vm` (router identities, with VM names and quickchr
  `createdAt` for virtual targets; RouterOS, arch, end state; ports
  re-resolved live, never hardcoded), `tooling` (control via centrs,
  capture via the frozen script, console tee required), `counting_rule`,
  `budget {counted_writes, reboots, sessions, itemized}`,
  `baseline_snapshot`, `steps[]` (each with why/stimulus/commands/
  read-back/expect/evidence/writes/fail_action), `stop_conditions[]`,
  `outcomes[]` (exact observable → which models die/survive),
  `spend_log[]`.
- Step `.jsonl` record shapes: one JSON object per line. Overlay
  frames: `{seq, direction, capture_point, ts: "redacted", frameHex,
  decode: {ok, entries: [...]}, note}`, from secrets-disabled captures
  or with auth fields redacted. M2 transcript records:
  `{seq, direction, path, ts: "redacted", decode: {ok, entries: [...]},
  redacted: [keys], note}`, with no `frameHex` and no hash of the
  original bytes. Both pass the redaction check before staging. Router
  errors and malformed frames are recorded as data, never thrown.

#### Budgets and gates (fixed)

- Spend vocabulary: `Nw+Mr` = N counted writes + M reboots, per leg,
  fixed (e.g. `8w+0r standalone`). Counting: each control add/set = 1w;
  +1 per restore-verify branch; device-rejected commands 0w (rejection
  is data); all captures and native reads 0w; quickchr start/stop 0r.
  Relay opens are not writes, but a leg that opens more than a few
  states a session budget.
- Writes to CHRs this track created need no approval: they are test
  routers. Approval-free means a live match on both name and quickchr
  `createdAt` against a `handoff.yaml` `lab.machines` record; a name
  alone is not enough. Without that match — real hardware, another
  project's quickchr machine, or a machine that reuses a recorded
  name — the write needs the user's explicit per-leg "yes" in that
  session. Either way, each write leg needs a stated budget, named
  router identities and ports (VM names for virtual targets), baseline
  snapshot, restore step, and stop conditions BEFORE it runs, and its
  spend is recorded. Read-only census needs none of this. Validate any RouterOS command with
  centrs before sending it; treat a rejection as data, not an obstacle
  to route around.
- One worker = one slice, ≤10 candidate fields, ≤1 error/reject
  behavior, ≤2 discriminating experiments per unresolved field. Never
  share a mutable VM pair between workers. Disjoint owned paths per
  worker, stated in the brief.
- Workers NEVER edit `profiles/**`, `physical/*`, READMEs, or
  `GLOSSARY.txt` — they submit evidence plus proposed YAML fragments
  under `work/2026-11-romon/proof/<slice>/`. The coordinator integrates
  canonical edits sequentially, one slice at a time.
- No RoMON work goes to centrs from this track until the consumer gate
  passes.

#### Reviewer protocol (fixed, blind)

- The reviewer owns exactly one dir (`proof/<phase>-reviewer/`),
  touches nothing else, makes no canonical edits, and stays offline
  (no VMs, no RouterOS contact; Rosetta read-only with hash
  re-verified against the generated `rosetta-inventory.yaml`;
  `source-inventory.yaml` stays the R0/R0.1 source record).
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

Track version-scoped tuples, not percentages of CLI counts:

- Relay messages and errors observed, named with evidence, still
  unknown, and blocked, per version and per agent/target pairing.
- Candidate overlay message types and which are observable with the
  tested packages/topologies.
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

The pilot is complete when A–D pass for L0, W1, R1 and R2, with
executable follow-up work in E. A batch is complete only when every
observed field and selected source candidate is classified, every
claimed mapping has evidence, and remaining gaps have bounded next
steps. Neither milestone means that all RoMON bytes have been
enumerated.

## Consumer gate (centrs)

centrs starts RoMON work only when all of these hold. The coordinator
checks them and records the result in `handoff.yaml`:

1. #24's done-when list is met on 7.25.3, with W1–W4 repeated against
   a 6.49.23 target and on 7.26.
2. #25 is closed, and W5 has run the terminal through the relay.
3. #26 is closed with its whole done-when list met: the matrix
   (including the cells that do not work), redacted transcripts,
   promoted wire facts, and the SSH-versus-WinBox comparison, which S1
   writes.
4. R1–R7 each have promoted entries or a reviewed, precise blocker. R3
   records coverage, key provisioning and replay as three claims. R4
   shows a relayed link to a target two hops away, or a blocker. R6
   accounts for the relay's timing: the connect wait, how long an idle
   link lasts, and what a lost link looks like on the wire.
5. The schema states what the agent sees (it decrypts the target's
   WinBox session and receives the target's password) and what each
   relay costs in sessions on the agent and the target.
6. Every remaining unknown is an `open-questions` entry with a bounded
   next step, and none of them changes how centrs opens, routes or ends
   a link.

The handoff to centrs is then a list of pointers into the schema, not a
separate spec: the relay messages, the failure table, the session-cost
rule, the CDB resolution rule, and the open questions. centrs writes
its own design from it.

## Landing

R0 and R0.1 land with PR #17. Each later slice or small group of slices
starts a fresh branch from `main` (`research/romon-<slice>`), opens a
draft PR on its first push, and merges at its checkpoint; the next
starts from `main` again. `handoff.yaml` records `branch:` and `pr:`.
This follows the proposals in #15. PRs here squash-merge with the PR
title as the commit subject, so a PR that carries a handoff has a title
that starts with its `checkpoint:` label; the checkpoint check then
holds on `main` too.

## Ready-to-start assignment

R0 and R0.1 are done. After #17 merges, start A and B concurrently,
static and offline only: the candidate ledger (tik4net §4–§6 claims,
the R0.1 static leads, the grawity map), the capture reader and overlay
codec skeleton, the native relay client with redaction, and the proxy
fixes. A static pass, if needed, is limited to `romon`'s port and
stream handling (R6 leads) and the `[127,*]` handler map. The first
integration checkpoint is the ledger plus offline tests. Then write
the L0 leg sheet and run the pilot (C) on this track's own CHRs, have
the blind reviewer check the pilot evidence, promote through D, and
order the E batches as above.

## Phase R status and orchestrator handoff (R0.1, 2026-12-29)

Status at this revision: R0 and R0.1 done, 0w+0r. Issues #24 (relay,
rewritten), #25 (terminal) and #26 (`/tool/romon/ssh`) hold the
consumer-facing questions. No canonical profile exists yet; no VM has
been touched by this track.

Carried blockers and known opens at this revision:

- R0's strings/imports tables and R0.1's disassembly listings live in
  session scratch, not in the repo. `source-inventory.yaml` has the
  binary hashes from both rounds and R0.1's `mproxy` addresses; R0's
  six entry-point addresses were never recorded and must be
  re-derived. The first static worker re-derives anything it cites.
- The overlay header's open points (type numbering, the 24-byte field,
  TLV tag 2, the data sub-header) have static answers from the 7.25.3
  `romon` binary since A/B: an 8-byte sequence and a 16-byte HMAC-MD5,
  among others. `candidates.yaml` has one row per claim; captures in R1,
  R2, R3 and R6 decide.
- Key 6 of command 2001 is unexplained.
- The decrypting proxy no longer logs messages with credentials (A/B).
- `romon.ko` is unanalyzed; it gets a blocker unless a capture needs it.
- The MUM US 2015 video is untranscribed.

### Durable handoff rule

Session state, chat history, and subagent result references do not
survive a session boundary. Files and git do. Before ending any
coordinator session — and early, if context runs low — write or update
`work/2026-11-romon/handoff.yaml` with:

- The checkpoint label, branch and PR, and `git status` state.
- Slices done, in progress, and queued.
- Proven, disproven, unknown, and blocked items per slice.
- Evidence paths for every claim.
- Budgets approved versus spent (counted writes, reboots and session
  budgets), per leg.
- VM state: named VMs stopped or running, and whether every leg's
  baseline was restored.
- The exact next action, specific enough for a fresh coordinator.

Then commit and push: stage the track's files (plan, handoff, proof
dirs, fixtures, tests, canonical YAML), commit with a subject that
starts with the handoff's `checkpoint:` value and names the slice and
outcome, and push to the branch so the successor starts from pushed
state. Never end a session with a written-but-not-pushed handoff — a
handoff that is not pushed is an incomplete handoff. If push fails
(network, auth, hook rejection), stop and report; do not rebase,
force-push, or rewrite history to get it out.

A successor coordinator verifies the checkpoint without needing the
handoff to name its own commit. First it fetches and picks the ref: if
the handoff's `pr:` is merged, `main` at `origin/main`; otherwise the
handoff's `branch:` at its origin tip (`git status` not behind). Then
`git log -1 --format=%s -- work/2026-11-romon/handoff.yaml` must start
with the handoff's `checkpoint:` value. It then reads that file and this plan — not prior
chat. If "what was spent against which budget, and are the VMs
restored" cannot be answered from `handoff.yaml` plus the per-leg
control files alone, the handoff is incomplete.

### Orchestrator prompt (copy verbatim)

```text
You are the coordinator for m2ir RoMON discovery. First verify the
checkpoint: git fetch; work on origin/main if the handoff's pr is
merged, else on the tip of its branch; git status is clean and not
behind; and
`git log -1 --format=%s -- work/2026-11-romon/handoff.yaml` starts with
the handoff's `checkpoint:` value. Read AGENTS.md, README.md, DESIGN.md,
llms.txt, .github/instructions/ for every path you touch,
work/2026-11-romon/romon-discovery-plan.md (including the handoff rule),
work/2026-11-romon/handoff.yaml, and issues #24, #25 and #26 before
assigning anything.

Model/role split: you coordinate and integrate; up to 3 worker subagents
do bounded slices. Workers NEVER edit profiles/**, physical/*, README.md
files, or GLOSSARY.txt - they submit evidence plus proposed YAML
fragments as files under work/2026-11-romon/proof/<slice>/ plus a
fragment file. You alone integrate canonical edits, sequentially, one
slice at a time.

Hard gates:
- Writes to CHRs this track created need no approval: romon-* quickchr
  machines whose name and createdAt are recorded in handoff.yaml
  lab.machines. A write to any other router - real hardware, or another
  project's quickchr machine - needs the user's explicit per-leg "yes"
  in this session. Approval-free needs a live match on both name and
  createdAt; a name alone is not enough. If a romon-* name already
  exists before you create it, stop; never adopt it. Every write leg,
  approved or not, needs a stated budget (counted writes + reboots,
  and sessions where it opens relays), named router identities and
  ports (VM names for virtual targets), baseline snapshot, restore step,
  and stop conditions BEFORE it runs. Validate any RouterOS command with centrs
  before sending it; treat a rejection as data, not an obstacle to
  route around.
- One worker = one slice, <=10 candidate fields, <=1 error/reject
  behavior, <=2 discriminating experiments per unresolved field.
- Never share a mutable VM pair between workers. Disjoint owned paths
  per worker, stated in the brief.
- RoMON secrets and lab passwords are auth material: never in commands,
  chat, or committed bytes. Relay connect requests carry the target's
  password: redact keys 7 and 8 before anything is written; committed
  M2 records carry no frame bytes; run the redaction check before
  staging anything a leg wrote.
- No RoMON work goes to centrs until the plan's consumer gate passes.

Sequence:
1. S0 (you, no subagents): verify the checkpoint, run bun run ci and
   record the counts, re-check one R0.1 binary hash from
   source-inventory.yaml, and freeze the A/B contracts and the pilot
   candidate list with budgets. Report before dispatching.
2. A/B-startup, parallel workers, offline only: (a) A: the generated
   rosetta-inventory.yaml and candidates.yaml (tik4net section 4-6
   claims, R0.1 static leads, every grawity variant); (b) B-capture:
   quickchr pcap reader, overlay codec skeleton, lab scripts;
   (c) B-relay: native relay client and terminal client on ws3c, the
   redaction check, and the decrypting proxy fixes. Each worker returns
   {complete, evidence[], unresolved[]} and writes its full report to
   its proof/ directory - chat text is not the record.
3. You: reconcile, write the L0 leg sheet, create and record the
   romon-* CHRs, and run the pilot (L0, W1, R1, R2). Before each write,
   check the target's live name and createdAt against lab.machines;
   STOP for the user's per-leg yes whenever that match is absent, and
   never take one from a general go-ahead.
4. Reviewer worker (fresh context), once the pilot evidence exists and
   before promotion: independently reconstruct one new mapping per
   pilot slice from raw evidence, without reading the proposer's
   labels. Report agreement or the exact discrepancy.
5. D-pilot: integrate fragments into the target profiles, add replay
   fixtures + tests, update counts and GLOSSARY.txt, run bun run ci and
   bun run lint:ci (flag any lint error as yours).

Handoff rule: before ending any session, write
work/2026-11-romon/handoff.yaml per the durable handoff rule in the
plan, then commit and push the track's files (subject starts with the
checkpoint label and names the slice and outcome). If context runs low,
write the handoff and push early rather than finishing a slice - a
pushed handoff beats a completed slice nobody can resume.
```

### Replacement orchestrator prompt (compact, for context pressure)

When the outgoing coordinator is under context pressure, it hands off
with this instead of the full prompt above. Same authority, less
preamble — the plan carries the details.

```text
You are the replacement coordinator for m2ir RoMON discovery. The
outgoing coordinator pushed a handoff: git fetch, then work on
origin/main if the handoff's pr is merged, else on its branch's tip.
Read
work/2026-11-romon/handoff.yaml (checkpoint, branch, PR, queued slices,
unresolved items, budgets, VM state, next_action) and
work/2026-11-romon/romon-discovery-plan.md (gates, budgets, reviewer
protocol, handoff rule), verify that
`git log -1 --format=%s -- work/2026-11-romon/handoff.yaml` starts with
the handoff's `checkpoint:` value, then continue exactly at next_action.

Standing rules (full text in the plan): you coordinate and integrate,
up to 3 bounded workers; workers never edit canonical YAML; a write
needs no approval only when the target's live name and createdAt match
a handoff.yaml lab.machines record, and otherwise needs a fresh per-leg
"yes" obtained in YOUR session (prior
approvals do not carry over); secrets and relay credentials never in
commands, chat, or committed bytes; no RoMON work goes to centrs before
the consumer gate passes. End every session with a written
handoff.yaml, commit, and push. If context runs low, hand off early
with this same prompt.
```

### Slice queue at this revision

- `R0` — source harvest + static recon + plan. Done, 0w+0r.
- `R0.1` — tik4net, static `mproxy` and WinBox 4 leads, issues #24–#26,
  this revision. Done, 0w+0r.
- `S0` — coordinator checks (checkpoint, `bun run ci` counts, one
  hash), contracts and budgets frozen.
- `A/B-startup` — generated Rosetta inventory, candidate ledger, capture
  reader, overlay codec skeleton, lab scripts, relay and terminal
  clients, redaction check, proxy fixes. Static and offline; no gate
  beyond the standing rules.
- Pilot (C): `L0` lab bring-up (write leg, own CHRs); `W1` open a link, with the
  drop-one replay (#24 question 1); `R1` header census; `R2` discovery
  TLVs; then the blind review of the pilot evidence.
- `D-pilot` — promotion of the pilot's results, with the consumer
  check. Each later batch promotes its own results at its boundary.
- Relay (E): `W2` routing and several links (#24 question 2); `W3`
  failures, one case per leg (#24 question 3, write legs); `W4` link
  lifetime and fan-out (#24 question 4, session budget).
- Terminal: `T1` on a direct session (#25), then `W5` through the relay
  (#24 question 6).
- `W6` — WinBox 4 through the fixed decrypting proxy, with CDB files
  saved for each case (#24 questions 1 and 5). Needs someone to drive
  the WinBox GUI.
- `S1` — `/tool/romon/ssh` matrix (#26, write legs for keys and users).
- Overlay (E): `R3` secrets/MD5 (write legs, secrets rule); `R4`
  forwarding and the multi-hop relay (3-VM chain); `R5` ping/echo; `R6`
  stream engine (port open/close, TCP-like behavior, first from W and S
  captures); `R7` the SSH stream (from S1 captures).
- Versions: W1–W4, R1 and R2 again with a 6.49.23 target and on 7.26.
- `G` — consumer gate review, then the pointer list for centrs.
