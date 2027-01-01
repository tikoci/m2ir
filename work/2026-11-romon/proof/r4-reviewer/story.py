# cspell:ignore DSEH seqerr SEG
# What each sender put on each link, in runs, on one clock.
#   python3 -I story.py <from s> <to s>     s after the first frame of agent ether2
# A frame sent into a dead link is in the sender's file only, so each sender is
# read from its own file. Clock offsets come from equal frames in the two files.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from frames import *

OWN = {'a2': ('l1', 0), 'm2': ('l1', 1), 't2': ('l2', 0), 'm3': ('l2', 1), 'a3': ('l3', 0), 't3': ('l3', 1)}


def offsets():
    """Seconds to subtract from each file to be on the clock of agent ether2."""
    off = {('l1', 0): 0.0}
    def med(a, b):
        ia, d = {}, []
        for t, f in cap(*a):
            ia.setdefault(f, t)
        seen = set()
        for t, f in cap(*b):
            if f in ia and f not in seen:
                seen.add(f); d.append(t - ia[f])
        d.sort()
        return d[len(d) // 2], d[len(d) // 20], d[-len(d) // 20]
    off[('l1', 1)] = med(('l1', 0), ('l1', 1))
    return off, med


if __name__ == '__main__':
    a, b = float(sys.argv[1]), float(sys.argv[2])
    want = sys.argv[3] if len(sys.argv) > 3 else 'qrDSEH'
    t0 = cap('l1')[0][0]
    ev = []
    for who, (l, e) in OWN.items():
        for t, f in cap(l, e):
            if not a <= t - t0 <= b: continue
            d = dec(f)
            if d['src'] != who: continue
            if d['t'] == 5: k, c = 'hello', 'H'
            elif d['t'] == 4: k, c = 'seqerr', 'E'
            elif d['t'] == 1: k, c = f"ask for {d['i42']} n{d['n']} mode{d['b56']}", 'q'
            elif d['t'] == 2: k, c = f"reply {d['i48']} to {d['i42']} n{d['n']} mode{d['b56']}", 'r'
            elif 'seg' in d:
                p = [x for x in d['ports'] if x != 4][0]
                k, c = f"stream {p} {d['i42']}>{d['i48']} {d['seg']} {d['pl']}", 'S'
            else: k, c = f"data {d['i42']}>{d['i48']} {d.get('ports', '')}", 'D'
            if c in want: ev.append((t - t0, who, k))
    ev.sort()
    runs = []
    for t, who, k in ev:
        r = next((r for r in reversed(runs) if r[1] == (who, k)), None)
        if r and t - r[2] < 1.2: r[2] = t; r[3] += 1
        else: runs.append([t, (who, k), t, 1])
    for s, (who, k), e, n in runs:
        print(f'{s:8.2f} {"" if n == 1 else f"..{e:.2f}":>9} {n:4} {who} {k}')
