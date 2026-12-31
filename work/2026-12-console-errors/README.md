# RouterOS console errors, read from the program

How the error texts in
[`std-errors.yaml`](../../profiles/winbox-ipc/std-errors.yaml) (`error-text`)
and [`console-errors.yaml`](../../profiles/winbox-ipc/console-errors.yaml)
were found on 2026-12-30. The YAML holds the results.

## Check a new release

```bash
bun work/2026-12-console-errors/read-console-errors.ts 7.24.8 7.20.8
```

This downloads the x86 packages from MikroTik and needs `unsquashfs`. It
compares the number tables and the version ranges of the messages with the
schema. A release that is not in `versions-read` is compared with the nearest
one there: 7.24.9 with 7.24.8, and 7.22 with both 7.21.5 and 7.23.4. It cannot
find a message the schema lacks. With a second version it also prints the
sentences that only one of the two has. Review those, then update
`versions-read`, `to` and `from`.

## Method

1. **Versions.** All v7 entries under Long-term on MikroTik's
   [changelog page](https://mikrotik.com/download/changelogs/long-term-release-tree):
   7.20.7, 7.20.8, 7.21.4, 7.21.5, 7.23.4 to 7.23.8 and 7.24.6 to 7.24.8. Also
   6.49.24, 7.25.3 and 7.26rc4. The package hashes are in
   [`packages.sha256`](packages.sha256).
2. **Number tables.** The console and `libumsg.so` each keep an array of 15
   string pointers, indexed by the low 16 bits of the error. Both arrays are
   the same in all 15 versions.
3. **Messages.** [`raise-sites.py`](raise-sites.py) suggests texts that the
   console raises as errors. To these were added all strings with `%n`, the
   placeholder for an argument, and a reading by eye of the other sentences in
   every version, in `/nova/bin/login` and in the command data
   (`/nova/lib/console/1073741824.mem`).
4. **Live replies.** About 450 commands ran on CHR 6.49.24, 7.20.8, 7.21.5,
   7.23.8, 7.24.8, 7.25.3 and 7.26rc4, over SSH exec and, on v7, on an
   interactive terminal, some also as a user in the `read` group. The
   failed replies are in
   [`rejections.jsonl`](../../fixtures/console-errors/rejections.jsonl), from
   the terminal only those with a known message. To find messages that this
   hides, 357 commands that failed over SSH exec were compared with their
   terminal reply, and every other terminal reply was read. `exit` is the SSH
   exec exit status. The location that SSH exec adds is kept. `other` lists the
   lines that are no message.
5. **Exit status.** [`probe-exit-status.ts`](probe-exit-status.ts) ran 21
   commands up to five times each on freshly installed CHRs of the same seven
   versions, 15 of them again while a script loop kept the CPU busy. The runs are in
   [`exit-status.jsonl`](../../fixtures/console-errors/exit-status.jsonl). The
   same runs showed that a rejected value is printed as typed, with spaces and
   line breaks.
6. **Numbers in use.** [`errno-census.py`](errno-census.py) lists the constants
   near calls of `nv::errorMsg`, run over all of `/nova/bin` and `/lib` of
   7.20.8 and 7.25.3.

## Limits

- 88 of the 150 messages were read from the program and not seen live.
- The list can still lack messages. Texts written straight to the terminal,
  in command data or in other programs have no common mark to search for.
- Texts behind `failure:` come from other programs and are not listed. Behind
  `Script Error:`, fixed texts are listed; texts put together from the values,
  such as `cannot add string to time interval`, are not.
- Optional packages were not read.
- x86 packages only. Other architectures were not compared.
- Message templates are shortened. `value of {name} must {text}` stands for 13
  strings in 7.25.3.
- [tik4net](https://github.com/danikf/tik4net) and
  [centrs](https://github.com/tikoci/centrs) recognize errors by text too.
  Their lists were used to look for gaps, not copied.

[Networka](https://github.com/narrowin/networka/pull/76) proposes using
these messages to give `nw run` an exit code.
