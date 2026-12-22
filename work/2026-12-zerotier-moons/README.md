# ZeroTier over WinBox: moons, bonding, peer hints (2026-12-22)

Tracking issue: [#19](https://github.com/tikoci/m2ir/issues/19). This came out of
a forum question about which RouterOS release had a ZeroTier `orbit` command
([forum.mikrotik.com 275230](https://forum.mikrotik.com/t/self-hosted-zerotier-controller-on-a-hap-ax/275230/8)).
The first question was whether the moon commands can still be used by going
around the console. The second was which other ZeroTier settings are reachable.

The field maps are in
[`gui-handlers.yaml`](../../profiles/winbox-ipc/gui-handlers.yaml) (`zerotier-*`);
this note holds the method and the experiments behind them.

| Feature | Reachable? | How |
|---|---|---|
| Moons | yes, hidden | WinBox `[149,1]` commands 2-6; make the `.moon` off the router |
| Bonding policy | on or off only | `/zerotier set backup-priorities=`, visible, 7.23 and later; always active-backup |
| Static peer addresses | yes | `/zerotier/peer/hint`, visible, 7.23 and later |
| Low-bandwidth mode | **no** | the daemon supports it, but nothing in RouterOS sets it |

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
  says it had never been seen (now recorded in `std-errors.yaml`).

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
- **Better:** make the `.moon` off the router. This worked on 7.25.3 with the
  standard port, and needs only the moon node's *public* identity:
  1. `zerotier-idtool initmoon a.public > m.json`
  2. set `stableEndpoints` to `["198.51.100.1/9993"]`
  3. `zerotier-idtool genmoon m.json`
  4. copy the `.moon` to both routers and send command 3 (import-moon) on each

  With no root server reachable, B then showed A as role MOON with an active
  path on `198.51.100.1/9993`, and its network came up `OK`.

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

## Bonding: `backup-priorities`

`/zerotier set zt1 backup-priorities=ether2:1,ether3:2` is a normal console and
REST property, first present in 7.23 (7.22 lacks it). The 7.25.3 `.jg`
does not list it, so WebFig does not show it there; the 7.26rc2 `.jg` does. On
the wire it is `[149,1]` key `0x0a`, a flat u32 array `[3, 1, 4, 2]` of interface id and priority pairs.

When the array is not empty, the handler writes `linkscore.conf` and this fixed
`local.conf` block. No field feeds into it, so no other policy can be chosen:

```json
"defaultBondingPolicy": "custom-active-backup",
"policies": { "custom-active-backup": { "basePolicy": "active-backup",
  "activeReselect": "optimize", "failoverInterval": 1000 } }
```

Two nodes on 7.25.3 with two direct links (ether2 198.51.100.0/24, ether3
203.0.113.0/24), both set the same way:

| step | result |
|---|---|
| not set | peer `bonded=no`; paths on both links, either one preferred |
| `ether2:1,ether3:2` | `bonded=yes`, preferred path on ether2 |
| `ether2:2,ether3:1` | preferred path on ether3 |
| ether2 disabled on B during a 1 s ping | one ping lost, then ether3 |
| ether2 enabled again | preferred path back on ether2 |

A write over WinBox (SETOBJ) works like the console one. Every change restarts
the ZeroTier service.

## Peer hints

`/zerotier/peer/hint` (`[149,6]`, also 7.23 and later, also in the 7.26rc2 but
not the 7.25.3 `.jg`) gives a node the addresses of a known peer. The handler
writes them to `local.conf` as a `virtual` try-list. `identity` takes the peer's full public
identity; the bare 10-hex address is refused.

Test: both nodes limited to the lab links, so no root server was reachable. B had
joined a network hosted on A.

| B | network status | A as a peer |
|---|---|---|
| no hint, after 30 s | `REQUESTING_CONFIGURATION` | absent |
| hint for A, `198.51.100.1/9993` | `OK` within 10 s | LEAF, direct path |

For reaching known nodes without the public roots, this does the job of a moon
through a supported menu. It does not relay for other nodes, as a moon does.

## Low-bandwidth mode

Not available. `zerotier-one` reads `lowBandwidthMode` from `local.conf`. The
handler writes only the bonding block and the hint list there. It has no string
for this setting, nor for `forceTcpRelay`, `allowTcpFallbackRelay`,
`allowSecondaryPort`, `portMappingEnabled` or the daemon's `/config/settings`
endpoint, in any of 7.1.5, 7.9.2, 7.15.3, 7.20.8, 7.21, 7.22, 7.23, 7.24.8,
7.25.3 and 7.26rc2. The console menu has no argument for it either.

An OK reply to SETOBJ proves nothing here: an unknown key (`0x0b`) was accepted
and dropped.

## Static analysis

- Packages: the `zerotier` npk from each release's `all_packages-arm64` archive.
  `/nova/bin/zerotier` is a 32-bit ARM binary even on arm64; `zerotier-one` is
  aarch64.
- Method: disassembly with the imported `nv::message` accessors named, then a
  census of the keys passed to each getter and insert.
- The key set gains `0x0a` and `0x7101`-`0x7104` in 7.23 and is the same size in
  7.24.8, 7.25.3 and 7.26rc2.
- The 7.26rc2 `.jg` adds the controller, member and peer hint dialogs
  ([7.26beta3 changelog](https://download.mikrotik.com/routeros/7.26beta3/CHANGELOG):
  "add ZeroTier controller, member and peer hint settings"). Its field ids and
  types match the ones found here from the 7.25.3 binary and wire. The 7.26rc2
  `.jg` has no moon command, and the console on 7.26rc2 still answers
  `/zerotier/orbit-moon` with "bad command name". The hidden IPC moon commands
  were not tried on 7.26rc2.
- The route gateway key is `0x050f`, not `0x500f`. A GETALL on `[149,3]` with a
  route `198.51.100.0/24@192.0.2.1` returned it under `0x050f` on 7.25.3 and
  7.26rc2, and the 7.26rc2 `.jg` uses the same id (`m50f`).

## Fixture

[`capture.ts`](capture.ts) made
[`7.25.3-zerotier.json`](../../fixtures/winbox-ipc/7.25.3-zerotier.json) on
node A with both nodes bonded and hinted. It replaces identities with same-length
placeholders before writing.

## Open

- **Seed-only `orbit-moon`:** still never fetches the world. This time the seed
  was a live, bonded, direct LEAF peer that had the moon loaded, and the moon
  stayed at `:?` for over 3 minutes. That rules out the QEMU NAT effect
  suspected earlier. The cause is unknown; use import-moon.
- **IPv6 `Prfx` elements:** not tried.
- **Command 1 on `[149,1]`:** accepted, no visible effect.
- **Handlers 100-102:** registered in the binary, not probed.

## Secrets

- GETALL `[149,1]` key `0x000002` returns the full ZeroTier identity
  **including the secret half**. So do the REST replies to
  `PATCH /zerotier/zt1` and `GET /zerotier` (7.25.3 and 7.26rc2).
  `GET /zerotier?.proplist=name,identity.public` returns only the public half.
- `.moon.json` carries `signingKey_SECRET`; the `.moon` does not.
- Any schema entry or tooling must treat these as secrets. This note records
  only node IDs and moon IDs.
