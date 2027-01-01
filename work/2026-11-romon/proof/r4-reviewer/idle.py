# cspell:ignore SEG
# When a stream that hears nothing ends: last heard, own acks, for the silent links of R4
# and for two of S1 (their link was cut under 2 s after the open).
#   python3 -I idle.py
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from frames import *


def show(name, port, frames, own):
    ev = sorted((t, name_ in own, d['seg']) for t, d, name_ in frames if port in d.get('ports', ()) and 'seg' in d)
    o = ev[0][0]
    heard = max(t - o for t, mine, _ in ev if not mine)
    acks = [round(t - o, 2) for t, mine, s in ev if mine and s == 'ack' and t - o > 5]
    print(f'{name} {port}: last heard +{heard:.3f} s, own acks at {acks}')


t0 = cap('l1')[0][0]
for port, a in ((24831, 704), (17606, 738), (13302, 879), (29974, 912)):
    for side, files in (('agent', (('l1', 0), ('l3', 0))), ('target', (('l2', 0), ('l3', 1)))):
        fr = [(t, dec(f), name(f[6:12])) for l, e in files for t, f in cap(l, e) if a < t - t0 < a + 45]
        show(f'R4 {side}', port, fr, ('a2', 'a3') if side == 'agent' else ('t2', 't3'))
# That lab had other MACs: the agent is the side that sends to port 3.
old = []
for t, f in romon(CAPS + 'romon-agent-ether2-20261231T214634Z.pcap'):
    if f[14] == 3 and f[54] == 1 and len(f) >= 84 and u16(f, 58) == 0 and 3 in (u16(f, 70), u16(f, 72)):
        old.append((t, {'ports': (u16(f, 70), u16(f, 72)), 'seg': SEG[f[74]] if f[74] < 6 else f[74]}, 'a2' if u16(f, 72) == 3 else 't2'))
for port in (26909, 10388):
    show('S1 agent', port, old, ('a2',))
