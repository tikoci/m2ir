"""List the numbers that RouterOS programs pass to nv::errorMsg.

    python3 -I errno-census.py FILE...

Reads constants pushed just before each call in a 32-bit x86 program or
library, with objdump. "computed" counts calls without such a constant.
"""
import collections
import re
import subprocess
import sys

total = collections.Counter()
files = collections.defaultdict(set)
calls = computed = 0
for path in sys.argv[1:]:
    out = subprocess.run(
        ["objdump", "-d", "-M", "intel", "--no-show-raw-insn", path],
        capture_output=True, text=True, errors="replace",
    ).stdout
    window = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        ins = line.split("\t", 1)[1].strip()
        if ins.startswith("call") and "errorMsgE" in ins:
            calls += 1
            found = [int(m[1], 16) for x in window[-8:]
                     if (m := re.search(r"(?:push|mov .*,)\s*(0xfe00[0-9a-f]{2})$", x))]
            if found:
                total[found[-1]] += 1
                files[found[-1]].add(path.rsplit("/", 1)[-1])
            else:
                computed += 1
        window = [] if ins.startswith(("call", "ret")) else [*window, ins]
print(f"{calls} calls, {computed} computed")
for code in sorted(total):
    print(f"{code:#x} {total[code]:4} in {', '.join(sorted(files[code]))}")
