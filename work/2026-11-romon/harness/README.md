# RoMON harness

Tools for the pilot in `../romon-discovery-plan.md`. The claims they encode
are in `../candidates.yaml`; until a capture confirms one, the code that
decodes it is a hypothesis too.

| File | Does |
| --- | --- |
| `lab.ts` | creates, checks and removes the two-router lab (`up`, `check`, `down`) |
| `lab-setup.ts` | L0's writes: RoMON on, lab groups and users, with a snapshot before and after |
| `lab-machines.ts` | the write gate: live name and `createdAt` must both match `handoff.yaml` |
| `lab-secrets.ts` | throwaway credentials, in `~/.local/state/m2ir-romon/` with the captures |
| `pcap.ts`, `overlay.ts` | read quickchr's per-NIC capture; decode a RoMON frame into fields that cover every byte |
| `auth.ts` | names the secret a hashed frame was made with, and hashes frames of our own (R3) |
| `inject.py` | writes frames to one router's end of the socket link |
| `decode-pcap.ts` | the two together, as JSON lines or a summary |
| `relay.ts` | WinBox session to an agent, command 2001, routed requests, redacted transcript |
| `terminal.ts` | the WinBox terminal, direct or through a link |
| `refusal.ts` | tells a link refusal without a request id; shared by `relay.ts` and `make-fixtures.ts` |
| `leg.ts` | what the relay legs share from W4 on: routers, writes that are undone, sessions, stream segments, one part per run |
| `cleanup.ts` | removes a leg's rows by their list name and closes up, also after a failure; a failed run writes `failed-*` files |
| `redact.ts` | what may be written about an M2 message; the leak search |
| `capture-manifest.ts` | what a leg captured, by name, size and frame count; run it before `lab.ts down` |
| `check-redaction.ts` | run on everything a leg wrote, before staging |
| `extract-rosetta.ts` | regenerates `../rosetta-inventory.yaml` |

`bun test ./work/2026-11-romon/harness` needs no router. The WinBox 4 proxy
(`../../2026-11-jg-descriptors/winbox4/proxy.ts`) uses `redact.ts` too, through
`proxy-log.ts`.

A second lab beside the first needs both `M2IR_ROMON_PREFIX` (names, default
`romon`) and `M2IR_ROMON_LAB` (local state), and its own checkout, as
`handoff.yaml` records the machines. `wire.py` runs once per computer.

The lab's link loses frames in a burst, and its routers send 1 Mbit/s at most,
as a CHR with the free license does. For a run that must not lose frames use
`wire.py` and a long queue, or less output.

Needs quickchr 0.10 on PATH (`capture=on` links).
