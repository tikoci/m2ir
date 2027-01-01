# cspell:ignore ebe seg
"""What was still missing when the 27 old streams ended (W5, S1)?

    python3 -I killer.py    (reads the raw captures, writes killer.json)

Replays at the target's capture what its code does with an ack (romon
0x8057b22): a segment that the number passes or a range covers is done. What is
left at the last data the target sent is `open`. `arrived` is how often a
segment is in the agent's capture. The target's capture misses sends, so the
counts of sends are lower bounds.
"""
import collections, json, os, struct

D = os.path.expanduser("~/.local/state/m2ir-romon/captures/")
PAIRS = ["20261231T172738Z", "20261231T191857Z", "20261231T193213Z", "20261231T214634Z"]
M = 2**32
S = collections.namedtuple("S", "t target type seq ack data")


def load(name):
    b = open(D + name, "rb").read()
    div = {0xA1B2C3D4: 1e6, 0xA1B23C4D: 1e9}[struct.unpack_from("<I", b)[0]]
    out, now, o = collections.OrderedDict(), {}, 24
    while o + 16 <= len(b):
        s, u, c, _ = struct.unpack_from("<IIII", b, o)
        x = b[o + 16 : o + 16 + c]
        o += 16 + c
        if len(x) < 84 or x[12:15] != b"\x88\xbf\x03" or x[54] != 1 or x[59] & 1:
            continue
        sp, dp = struct.unpack_from(">HH", x, 70)
        target = sp in (3, 4)
        if not target and dp not in (3, 4):
            continue
        key = (sp, dp) if target else (dp, sp)
        end = struct.unpack_from(">H", x, 16)[0]
        seg = S(s + u / div, target, x[74], *struct.unpack_from(">II", x, 76), x[84:end])
        if seg.type == 0 and not target:
            now[key] = (*key, seg.seq)
        if key in now:
            out.setdefault(now[key], []).append(seg)
    return out


rows = []
for p in PAIRS:
    T = load(f"romon-target-ether2-{p}.pcap")
    A = load(f"romon-agent-ether2-{p}.pcap")
    for key, all_ in T.items():
        end = next((s for s in all_ if s.target and s.type == 5), None)
        data = [s for s in all_ if s.target and s.type == 2]
        if not end or len(data) < 50:
            continue
        first, t0 = next(s.seq for s in all_ if s.type == 1), all_[0].t
        rel = lambda x: (x - first) % M
        last = data[-1].t
        sent, size, done, next_ = collections.defaultdict(list), {}, set(), 0
        for s in all_:
            if s.target and s.type == 2:
                sent[rel(s.seq)].append(round(s.t - t0, 2))
                size[rel(s.seq)] = len(s.data)
            elif not s.target and s.type in (2, 3):
                next_ = max(next_, rel(s.ack))
                if s.type == 3 and len(s.data) >= 8:
                    v = [rel(n) for n in struct.unpack(f">{len(s.data) // 4}I", s.data)]
                    for a, b in zip(v[::2], v[1::2]):
                        done |= {q for q in size if q >= a and q + size[q] <= b}
                        tail = (len(v) // 2, v[-1])
        came = collections.Counter(rel(s.seq) for s in A.get(key, []) if s.target and s.type == 2)
        open_ = [q for q in size if q + size[q] > next_ and q not in done]
        most = max(sent, key=lambda q: len(sent[q]))
        top = max(q + n for q, n in size.items())
        rows.append({
            "capture": p, "port": key[0], "agent's port": key[1],
            "last data of the target, s": round(last - t0, 2), "reset, s": round(end.t - t0, 2),
            "the agent's next byte": next_,
            "that segment: sends seen": len(sent.get(next_, [])), "times it arrived": came[next_],
            "its last send, s": (sent.get(next_) or [None])[-1],
            "open segments": len(open_), "of these, never arrived": sum(came[q] == 0 for q in open_),
            "last ack with ranges: how many, and does the last end at the top": [tail[0], tail[1] == top],
            "the segment sent most often was named before the end": most not in open_,
        })
n = collections.Counter()
for r in rows:
    n["streams"] += 1
    n["the agent's next byte never arrived"] += r["times it arrived"] == 0
    n["every open segment never arrived"] += r["open segments"] == r["of these, never arrived"]
    n["the segment sent most often was named before the end"] += r["the segment sent most often was named before the end"]
here = os.path.dirname(os.path.abspath(__file__))
json.dump({"sums": n, "streams": rows}, open(here + "/killer.json", "w"), indent="\t")
print(dict(n))
for r in rows:
    if r["open segments"] == r["of these, never arrived"]:
        print(list(r.values()))
