# ZeroTier moon commands over WinBox (2026-12-22)

Tracking issue: [#19](https://github.com/tikoci/m2ir/issues/19). This came out of
a forum question about which RouterOS release had a ZeroTier `orbit` command
([forum.mikrotik.com 275230](https://forum.mikrotik.com/t/self-hosted-zerotier-controller-on-a-hap-ax/275230/8)).
The question here is narrow: can the moon commands still be used by going around
the console? Nothing is promoted into `profiles/` yet.

**Result: partly.** All five moon commands still run over WinBox at `[149,1]`.
But `update-moon-json` writes an endpoint with no UDP port. A moon generated
that way can be imported, but other nodes can't reach it. When the endpoint
carries the right port by coincidence, a second node orbits the moon with a live
direct path.

## Background

- The `zerotier` extra package (arm and arm64 only) has defined `orbit-moon`,
  `drop-moon`, `import-moon`, `export-moon` and `update-moon-json` in
  `nova/lib/console/*.mem` since 7.1rc4. They are absent in 7.1rc3, and present
  in all 49 arm64 versions checked from 7.1rc4 to 7.26rc.
- On 7.20.8 and 7.25.3, the commands are hidden:
  - console `:parse` gives "bad command name";
  - REST gives 400 "no such command";
  - `/console/inspect` doesn't list them.
- help.mikrotik.com had a Moons section from April 2022 until 2022-05-11
  (edit comment "Remove moons"). The changelog shows the controller arriving
  in 7.3.

## Method

- **Lab:** arm64 CHRs under quickchr 0.10.0 on an Intel Mac (TCG).
  - Package `zerotier`, `device-mode zerotier=yes`, instance zt1 enabled.
  - 7.25.3: two nodes on a `socket::` ether2 (198.51.100.0/24) plus a user NIC.
    Node A `d6fafc30f5` was the moon; node B `4d8810747d` was the leaf.
  - 7.20.8: one node, `c61d27120e`.
- **Prober:** [`../2026-10-chr-extraction/ws3c/probe.ts`](../2026-10-chr-extraction/ws3c/probe.ts)
  in `raw` mode. This branch adds `--xarg <fullkey>=<type>:<value>`, with types
  `u32 ip str bytes ip6 u32a ipa stra ip6a msga`.
  - Array items are separated by commas.
  - In `msga`, elements are split by `|` and fields by `+`. Each field is
    itself an `--xarg` spec.
  - `ip` packs a dotted quad in network byte order.
- **Argument names and order:** taken from the console menu record
  (`nova/lib/console/1300234240.mem` in 7.25.3), then checked against strings
  in `/nova/bin/zerotier` and against `Prfx::Prfx(nv::message const&)` in
  `libumsg.so`.

```sh
bun work/2026-10-chr-extraction/ws3c/probe.ts --host 127.0.0.1 --port <winbox> \
  --user admin --pass '' raw 149 1 2 \
  --xarg 1=u32:1 --xarg '3=msga:0xfeff20=ip:198.51.100.4+0xfeff25=u32:30'
```

## Routing

- ZeroTier is process **149**. `nova/etc/net-remote/zerotier.x3` lists the
  route as `7=149,2`.
- The moon commands answer at **`[149,1]`**. That is the instance handler the
  WebFig descriptor (`zerotier-*.jg`) uses; peers are at `[149,5]`.
- `[149,2]` replies `ERROR_NOTALLOWED` to every command and `ERROR_NOTIMP` to
  GETALL.
- An unknown command number on `[149,1]` (and on `[24,2]`) also gets
  `ERROR_NOTALLOWED`. This is the first live sighting of that error;
  [`slice-c-verbs-errors-scratch.md`](../2026-11-winbox-attributes/slice-c-verbs-errors-scratch.md)
  says it had never been seen.

## Commands and arguments (`[149,1]`)

| cmd | console name | arguments |
|---|---|---|
| 2 | update-moon-json | `1` instance (u32) **or** `2` identity (string); `3` address (**message array** of `Prfx`); `4` moon-json (string: name of an existing `.moon.json` to update) |
| 3 | import-moon | `0xfe0001` instance; `4` moon (string: `.moon` file name) |
| 4 | drop-moon | `0xfe0001` instance; `4` moon (string: 16-hex moon id) |
| 5 | export-moon | `0xfe0001` instance; `4` moon (string: 16-hex moon id) |
| 6 | orbit-moon | `0xfe0001` instance; `4` moon (string: 16-hex moon id); `5` seed (string: 10-hex node id) |

Each element of the `Prfx` address array is a message with these fields
(from `libumsg` `Prfx::msgCommon` and its constructor):

| key | type | meaning |
|---|---|---|
| `0xfeff20` | u32, network byte order | IPv4 address; its presence means class IPv4 |
| `0xfeff25` | u32 | prefix length; default 32, rejected above 32; the address is masked to it |
| `0xfeff21` | 16 bytes | IPv6 address (class IPv6, prefix up to 128); not tried live |

## The missing port

- The handler prints each `Prfx` into the world's `stableEndpoints` as
  `a.b.c.d` (prefix 32) or `a.b.c.d/len`. In ZeroTier's own format, the part
  after `/` is the **port**.
- With the default prefix, the endpoint therefore has port 0. The generated
  `.moon` holds `04 c6336401 0000`, which is 198.51.100.1 with port 0.
- Key 4 (moon-json) doesn't help: the handler overwrites `stableEndpoints` for
  the matching root. A hand-edited `198.51.100.1/9993` came back as
  `198.51.100.1`.
- No `Prfx` field that carries a port was found.
- **Workaround:** set the zt instance port to 32 or lower and use an address
  aligned to that prefix. For example, port 30 with `198.51.100.4/30`.
- **Untried:** generating the `.moon` off-box with `zerotier-idtool` and
  loading it with import-moon.

## Requests and replies

7.25.3. A is the moon, B is the leaf.

| node | request | reply / effect |
|---|---|---|
| A | 2, `1=1`, key 3 as `u32a`/`stra`/`ip6a` (keys 3–40 swept) | "must specify at least one address" (key 3 is read as a message array) |
| A | 2, `1=1`, `3=[{0xfeff20=198.51.100.1}]` | OK. `/file` gains `000000d6fafc30f5.moon.json` and `000000d6fafc30f5.moon`; the handler runs `initmoon` and then `genmoon`. Endpoint `198.51.100.1`, so port 0 |
| A | 2, `1=1`, `3=[{0xfeff20=198.51.100.1, 0xfeff25=30}]` | OK, endpoint `198.51.100.0/30` (masked) |
| A | 2, `1=1`, `3=[{0xfeff20=198.51.100.4, 0xfeff25=30}]` | OK, endpoint `198.51.100.4/30`, which ZeroTier reads as port 30 |
| A | 3, `0xfe0001=1`, `4="000000d6fafc30f5.moon"` | OK. Instance restarts; the instance's `moons` (GETALL key `0x104`, REST `moons`) becomes `000000d6fafc30f5:<timestamp>` |
| B | 6, `0xfe0001=1`, `4="000000d6fafc30f5"`, `5="d6fafc30f5"` | OK. `moons` becomes `000000d6fafc30f5:?`. No world was fetched, and A never appeared as a peer in 3 min, with either the port-0 or the port-30 moon |
| B | 6 again, same moon | "already have this moon" |
| B | 6, seed `zz` | "invalid moon seed" |
| B | 3 with A's port-0 `.moon`, copied over | OK. Peer `d6fafc30f5` role MOON, but **no path and no latency** |
| B | 4, `4="000000d6fafc30f5"` | OK, `moons` cleared |
| A | zt1 `port=30`, address 198.51.100.4/24, then cmd 2 (`.4`/30) and cmd 3 | OK, moon imported |
| B | 3 with that `.moon` | Peer `d6fafc30f5` role **MOON**, latency 149 ms, path `active,preferred,198.51.100.4/30`. On A, `4d8810747d` shows role **LEAF**. Stable for 2 min |
| A | `.moon` deleted, then 5, `4="000000d6fafc30f5"` | OK, `.moon` written again from the daemon's world |
| B | 5 while the moon was still `:?` | "moon data not available" |

Earlier errors, before the argument types were known:

| request | reply |
|---|---|
| 4/5/6, no object id | `ERROR_UNKNOWNID` |
| 4/5/6, `0xfe0001=1`, no moon | FAILED "invalid moon identifier" |
| 5, `4=000000879c0b5265` | "unknown moon identifier" |
| 3, `0xfe0001=1`, no moon | "missing file '.moon'" |
| 2, no arguments | "must specify either instance or identity" |
| 2, `2="zt1"` | "invalid identity" |
| 2, `1=1`, zt1 disabled | "instance does not have identity" |

## 7.20.8

The keys and behavior are the same as on 7.25.3:

- cmd 2 with a `Prfx` array wrote `.moon.json` and `.moon` with endpoint
  `198.51.100.4/30`;
- cmd 3 imported it;
- cmd 5 exported it again after the file was deleted;
- cmd 6 on an existing moon gave "already have this moon";
- cmd 4 dropped it;
- a seed-only cmd 6 after the drop left `:?`;
- REST `/zerotier/orbit-moon` still gives 400.

7.15 was not tried.

## Open

- **Seed-only `orbit-moon`:** in this lab it never caused a WHOIS for the seed.
  Both CHRs sit behind QEMU user-mode NAT on one host, so a NAT effect can't be
  ruled out. Not settled; needs hardware or a routed lab.
- **IPv6 `Prfx` elements:** not tried.

## Secrets

- GETALL `[149,1]` key `0x000002` returns the full ZeroTier identity
  **including the secret half**. So does the REST reply to
  `PATCH /zerotier/zt1`.
- `.moon.json` carries `signingKey_SECRET`; the `.moon` does not.
- Any schema entry or tooling must treat these as secrets. This note records
  only node IDs and moon IDs.

## Landing

Branch `research/zerotier-moons`, draft PR referencing #19. It can land as is:
a research note plus a backward-compatible prober flag. Promotion into
`profiles/winbox-ipc/` waits until there is a reason to add the ZeroTier handler
to the schema.
