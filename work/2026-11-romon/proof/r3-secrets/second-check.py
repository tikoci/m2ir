"""R3, offline: the digest formula once more, in Python and from the raw captures.

  python3 second-check.py

Shares no code with harness/auth.ts. Three other formulas are tried on every
hashed frame too. Needs the captures and secrets in ~/.local/state/m2ir-romon;
prints counts only and writes them to control-second-check.json.
"""
import collections
import glob
import hashlib
import hmac
import json
import os
import struct

LAB = os.path.expanduser("~/.local/state/m2ir-romon")
HERE = os.path.dirname(os.path.abspath(__file__))
stored = json.load(open(f"{LAB}/secrets.json"))
secrets = {n: stored[f"romon-{n.lower()}"].encode() for n in ("S1", "S2", "LONG")}
# Set for a moment while looking for the way to write an empty entry.
secrets["made-up value"] = b"aaaa"


def md5mac(key, data):
    return hmac.new(key, data, "md5").digest()


def others(key, frame):
    return (
        md5mac(key, frame[14:]),
        hashlib.md5(key + frame).digest(),
        hashlib.md5(frame + key).digest(),
    )


out = {}
for path in sorted(glob.glob(f"{LAB}/captures/*-20261230T002946Z.pcap")):
    data = open(path, "rb").read()
    at, fits, byte15, other = 24, collections.Counter(), collections.Counter(), 0
    while at + 16 <= len(data):
        size = struct.unpack("<I", data[at + 8 : at + 12])[0]
        frame = data[at + 16 : at + 16 + size]
        at += 16 + size
        if frame[12:14] != b"\x88\xbf":
            continue
        digest = frame[26:42]
        hashed = digest != bytes(16)
        byte15[f"{'digest' if hashed else 'no digest'}, byte 15 = {frame[15]}"] += 1
        if not hashed:
            continue
        blank = frame[:26] + bytes(16) + frame[42:]
        name = next((n for n, k in secrets.items() if md5mac(k, blank) == digest), None)
        fits[f"type {frame[14]}, {name or 'NO SECRET FITS'}"] += 1
        other += any(digest in others(k, blank) for k in secrets.values())
    out[os.path.basename(path)] = {
        "hashed frames": sum(fits.values()),
        "whole frame, digest field zero, HMAC-MD5": dict(sorted(fits.items())),
        "without the Ethernet header, or MD5 with the secret before or after": other,
        "flag": dict(byte15),
    }
with open(f"{HERE}/control-second-check.json", "w") as f:
    f.write(json.dumps(out, indent="\t") + "\n")
print(json.dumps(out, indent=1))
