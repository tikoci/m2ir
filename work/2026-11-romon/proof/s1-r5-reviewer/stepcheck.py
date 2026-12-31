# cspell:ignore stepcheck nxt HHBBII
# Sequence, acknowledgement and length arithmetic of step-s1-stream.jsonl.
#   python3 -I stepcheck.py <step-s1-stream.jsonl>
import json, struct, sys
first = {}; nxt = {}; got = {}; bad = []; n = 0
for line in open(sys.argv[1]):
    r = json.loads(line); b = bytes.fromhex(r["frameHex"]); n += 1
    assert b[12:14] == b"\x88\xbf" and b[14] == 3 and struct.unpack(">H", b[16:18])[0] == len(b)
    if b[26:42] != bytes(16) or b[18:26] != bytes(8) or b[54:56] != b"\1\0" or b[56:60] != bytes(4): bad.append((n, "header"))
    s, d, ty, u, sq, ak = struct.unpack(">HHBBII", b[70:84]); size = len(b) - 84
    me, peer = (("T", "A") if s == 3 else ("A", "T"))
    if u: bad.append((n, "unknown byte"))
    if ty in (0, 1): first[me] = nxt[me] = sq
    if ty == 1 and ak != first[peer]: bad.append((n, "accept ack"))
    if ty == 2:
        if sq != nxt[me]: bad.append((n, "gap", sq - nxt[me]))
        nxt[me] = sq + size
        if ak != got.get(peer, first[peer]) and ak != nxt[peer]: bad.append((n, "data ack", ak - first[peer]))
    if ty == 3:
        if sq not in (0, first[me]): bad.append((n, "ack seq"))
        if not first[peer] <= ak <= nxt[peer]: bad.append((n, "ack range"))
        got[peer] = ak
    if ty == 4 and (sq, ak) != (first[me], first[peer]): bad.append((n, "close"))
print("frames", n, "bytes sent", {k: nxt[k] - first[k] for k in nxt}, "problems", bad)
