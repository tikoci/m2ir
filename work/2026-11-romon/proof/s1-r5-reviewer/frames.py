# cspell:ignore restzero BBII
# Decode the two kept frame files by hand, without harness/overlay.ts.
#   python3 -I frames.py <file.jsonl>
import json, struct, sys
def dec(b):
    assert b[12:14] == b"\x88\xbf"
    typ, flags, length = b[14], b[15], struct.unpack(">H", b[16:18])[0]
    seq = b[18:26].hex(); mac = b[26:42]
    src, dst = b[42:48].hex(":"), b[48:54].hex(":")
    count, ptr = b[54], b[55]
    did, word = struct.unpack(">HH", b[56:60])
    pay = 60 + 10 * count + (2 if count % 2 == 0 else 0)
    return dict(sender=b[6:12].hex(":"), len=len(b), type=typ, flags=flags, total=length, seq=seq,
        hmac0=mac == bytes(16), src=src, dst=dst, count=count, ptr=ptr, id=did, word=word,
        off=word & 0xfff8, fl=word & 7, body=b[pay:length], pad=b[length:])
if __name__ == "__main__":
    for line in open(sys.argv[1]):
        r = json.loads(line); b = bytes.fromhex(r["frameHex"]); d = dec(b)
        body = d.pop("body"); pad = d.pop("pad")
        out = [r.get("case", ""), r.get("tRel", r.get("t")), d["sender"][-5:], f"len={d['len']}/{d['total']}", f"type={d['type']} flags={d['flags']}",
            f"hmac0={d['hmac0']} seq={d['seq'][-8:]} hops={d['count']}/{d['ptr']} id={d['id']} word=0x{d['word']:04x} off={d['off']} fl={d['fl']} pad={len(pad)}"]
        if d["off"] == 0:
            s, t = struct.unpack(">HH", body[:4]); p = body[4:]; out.append(f"{s}->{t}")
            if 3 in (s & 0x7fff, t & 0x7fff):
                ty, u, sq, ak = struct.unpack(">BBII", p[:10]); out.append(f"st={ty} u={u} seq={sq} ack={ak} n={len(p)-10} {p[10:26]!r}")
            else: out.append(f"n={len(p)} head={p[:4].hex()} restzero={not any(p[4:])}")
        else: out.append(f"piece n={len(body)} zero={not any(body)}")
        print(*out)
