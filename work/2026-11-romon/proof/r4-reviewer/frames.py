# cspell:ignore dgram segflag SEG
# The R4 reviewer's own frame reader. It does not use harness/overlay.ts.
#   python3 -I frames.py step       print the committed step file, one line a frame
#   python3 -I frames.py pcap L A B  RoMON frames of link L (l1 l2 l3), s A to B after the
#                                    first frame of the agent ether2 file
import json, os, struct, sys

CAPS = os.path.expanduser('~/.local/state/m2ir-romon/captures/')
STAMP = '20270101T024044Z'
NAMES = {
    '024680' + '1e64e3': 'a2', '0236931be0e1': 'a3', '02582f744eef': 'm2', '02491467b42d': 'm3',
    '0249e8472cdd': 't2', '02f4be3e90f1': 't3', '02aa00000001': 'A', '02bb00000002': 'M',
    '02cc00000003': 'T', '0180c20088bf': 'mc', 'ffffffffffff': '*', '000000000000': '0',
}
ENDS = {'l1': ('agent-ether2', 'middle-ether2'), 'l2': ('target-ether2', 'middle-ether3'),
        'l3': ('agent-ether3', 'target-ether3')}


def name(b):
    return NAMES.get(b.hex(), b.hex())


def pcap(path):
    d = open(path, 'rb').read()
    magic = struct.unpack('<I', d[:4])[0]
    assert magic in (0xA1B2C3D4, 0xA1B23C4D), hex(magic)
    per = 1e6 if magic == 0xA1B2C3D4 else 1e9
    o, out = 24, []
    while o + 16 <= len(d):
        s, u, n, w = struct.unpack('<IIII', d[o:o + 16])
        if o + 16 + n > len(d):
            break
        out.append((s + u / per, d[o + 16:o + 16 + n]))
        o += 16 + n
    return out


def romon(path):
    return [(t, b) for t, b in pcap(path) if b[12:14] == b'\x88\xbf']


def cap(link, end=0, stamp=STAMP):
    return romon(f'{CAPS}romon-{ENDS[link][end]}-{stamp}.pcap')


def u32(b, o):
    return struct.unpack('>I', b[o:o + 4])[0]


def u16(b, o):
    return struct.unpack('>H', b[o:o + 2])[0]


SEG = ['connect', 'accept', 'data', 'ack', 'close', 'reset']


def dec(b):
    t = b[14]
    r = dict(src=name(b[6:12]), dst=name(b[0:6]), t=t, fl=b[15], len=u16(b, 16), wire=len(b),
             seq=int.from_bytes(b[18:26], 'big'), auth=any(b[26:42]))
    if t > 3:
        r['rest'] = b[42:].hex()
        return r
    n = b[54]
    r.update(i42=name(b[42:48]), i48=name(b[48:54]), n=n, ptr=b[55])
    s = 60 if t == 3 else 62
    r['hops'] = [(u32(b, s + 10 * i), name(b[s + 10 * i + 4:s + 10 * i + 10])) for i in range(n)]
    e = s + 10 * n
    if t == 3:
        r.update(dgram=u16(b, 56), off=u16(b, 58) & 0xfff8, flags=u16(b, 58) & 7)
        # first multiple of 4 from 42 after the hops
        p = 42 + (((e - 42) + 3) // 4) * 4
        r['pad'] = b[e:p].hex()
        if r['off'] == 0:
            r['ports'] = (u16(b, p), u16(b, p + 2))
            if 4 in r['ports'] and len(b) >= p + 14:
                r['seg'] = SEG[b[p + 4]] if b[p + 4] < 6 else b[p + 4]
                r['segflag'] = b[p + 5]
                r['sq'] = (u32(b, p + 6), u32(b, p + 10))
                r['pl'] = len(b) - p - 14
        r['body'] = len(b) - p
    else:
        r.update(b56=b[56], b57=b[57:62].hex())
        recs, o = [], e
        while o + 2 <= len(b) and o < r['len']:
            tag, ln = b[o], b[o + 1]
            v = b[o + 2:o + 2 + ln]
            o += 2 + ln
            if tag == 1 and ln == 34:
                side = lambda q: (u32(v, q), u16(v, q + 4), u16(v, q + 6), name(v[q + 8:q + 14]))
                recs.append(('route', name(v[:6]), side(6), side(20)))
            elif tag == 2:
                recs.append(('rec2', ln, name(v)))
            elif tag in (3, 4, 5):
                recs.append((tag, v.decode('latin1')))
            else:
                recs.append((tag, v.hex()))
        r['recs'] = recs
        r['tail'] = b[o:].hex()
    return r


if __name__ == '__main__':
    if sys.argv[1] == 'step':
        here = os.path.dirname(os.path.abspath(__file__))
        for l in open(f'{here}/../r4-forwarding/step-r4-frames.jsonl'):
            j = json.loads(l)
            print(j['part'], j['case'], j['link'], j['tMs'], dec(bytes.fromhex(j['frameHex'])))
    else:
        link, a, b = sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
        t0 = cap('l1')[0][0]
        for t, f in cap(link):
            if a <= t - t0 <= b:
                print(f'{t - t0:.3f}', dec(f))
