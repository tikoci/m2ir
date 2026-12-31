"""List texts near places where the console program raises an error.

    python3 -I raise-sites.py PROGRAM

PROGRAM is /nova/bin/parser (v7) or /nova/bin/console (v6) of an x86 release.
Needs objdump. It finds the routine that formats "%s (%d)", takes the error
constructor it calls, and prints the strings loaded before each call to the
constructor or a thin wrapper of it. Pieces of one text are joined by " | ".
Calls without a string near them are listed by address.

This finds candidates, not all messages: it guesses the constructor from its
arguments, reads code in address order and can join texts of two branches. It
does not see text written straight to the terminal or kept in command data.
"""

import collections
import re
import struct
import subprocess
import sys

path = sys.argv[1]
data = open(path, "rb").read()
table, count = struct.unpack_from("<I", data, 28)[0], struct.unpack_from("<H", data, 44)[0]
headers = [struct.unpack_from("<8I", data, table + 32 * i) for i in range(count)]
segments = [(h[2], h[1], h[4]) for h in headers if h[0] == 1]


def string(address):
    for start, offset, size in segments:
        if start <= address < start + size:
            at = address - start + offset
            text = data[at : data.find(b"\0", at)]
            if len(text) > 1 and all(32 <= c < 127 for c in text):
                return text.decode()
    return None


dump = subprocess.run(
    ["objdump", "-d", "-M", "intel", "--no-show-raw-insn", path],
    stdout=subprocess.PIPE, text=True, errors="replace", check=True,
).stdout
code = []
for line in dump.splitlines():
    if m := re.match(r"\s*([0-9a-f]+):\t(.*)", line):
        named = re.sub(r"\s*<([^>]*)>", lambda k: " @" if k[1].endswith("@plt") else "", m[2])
        code.append((int(m[1], 16), named.strip()))


def target(ins):
    m = re.match(r"call +([0-9a-f]+)$", ins)
    return int(m[1], 16) if m else None


def first(i):
    while code[i][1] != "push   ebp":
        i -= 1
    return i


def last(i):
    while not code[i][1].startswith("ret"):
        i += 1
    return i


def strings(ins):
    found = (string(int(a, 16)) for a in re.findall(r"\b0x(8[01][0-9a-f]{5})\b", ins))
    return [text for text in found if text]


at = data.find(b"\0%s (%d)\0") + 1
format_address = next(at - o + v for v, o, n in segments if o <= at < o + n)
sites = [i for i, (_, ins) in enumerate(code) if hex(format_address) in ins]
routine = min(sites, key=lambda i: last(i) - first(i))
constructor = next(
    target(code[i][1])
    for i in range(routine, last(routine) + 1)
    if target(code[i][1])
    and any(code[j][1] in ("push   0x4", "mov    ecx,0x4") for j in range(i - 6, i))
)
raising = {constructor, code[first(routine)][0]}
for size, needs_no_text in ((60, False), (30, True)):
    for i, (_, ins) in enumerate(code):
        if target(ins) in raising:
            start, end = first(i), last(i)
            if end - start < size and not (
                needs_no_text and any(strings(code[j][1]) for j in range(start, i))
            ):
                raising.add(code[start][0])

texts, bare = collections.Counter(), []
for i, (address, ins) in enumerate(code):
    if target(ins) not in raising:
        continue
    near = []
    for j in range(i - 1, max(i - 45, 0), -1):
        before = code[j][1]
        if before.startswith("ret") or target(before) in raising:
            break
        near = strings(before) + near
    if near:
        texts[" | ".join(near)] += 1
    elif code[first(i)][0] not in raising:
        bare.append(hex(address))
for text in sorted(texts):
    print(text)
print(f"{len(bare)} calls without a text nearby: {' '.join(bare)}", file=sys.stderr)
