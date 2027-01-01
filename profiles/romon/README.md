# profiles/romon/

RoMON, MikroTik's management overlay on EtherType 0x88bf. *Not* an
`nv::message` profile: it has its own header and records. A WinBox stream inside
it has the framing of
[`transport.yaml`](../winbox-ipc/transport.yaml), and M2 only inside that.

- [`physical/romon.yaml`](../../physical/romon.yaml): how a frame divides into
  fields, and which bytes nobody has explained yet.
- [`profile.yaml`](profile.yaml): message types, discovery records, ports,
  datagrams in pieces, streams and how they resend, timing and secrets, with confidence and
  evidence on each entry.

To reach a router *through* another one, a client does not need RoMON frames
at all. It sends WinBox command 2001 to the agent router: see `romon-relay` in
[`mproxy.yaml`](../winbox-ipc/mproxy.yaml). The agent's own SSH command,
`/tool/romon/ssh`, works only at a console; the
[S1 report](../../work/2026-11-romon/proof/s1-ssh/report.yaml) compares the two.

The scope is narrow: RouterOS 7.25.3 only, up to two hops.
`open-questions` in `profile.yaml` lists what that leaves out.

[`fixtures/romon/`](../../fixtures/romon/) holds captured frames, and
[`test/profiles/romon/`](../../test/profiles/romon/romon-profile.test.ts)
decodes them with the YAML. The research trail is in
[`work/2026-11-romon/`](../../work/2026-11-romon/romon-discovery-plan.md).
