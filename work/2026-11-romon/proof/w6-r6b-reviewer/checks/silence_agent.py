# cspell:ignore inb nonr seg seqerr agentother 
import os,sys; from romon import *; from datetime import datetime; from collections import Counter
D=os.path.expanduser('~/.local/state/m2ir-romon-r6b/captures/')
F=[(t,f) for t,f in frames(D+'r6b-agent-ether2-20270101T210256Z.pcap')]
hm=lambda t:datetime.fromtimestamp(t).strftime('%H:%M:%S.%f')[:-3]
import subprocess
src=Counter(f[6:12].hex() for t,f in F); print('source MACs',src.most_common(4))
A=sys.argv[1]
last=None; inb=Counter(); nonr=0
def kind(f):
    if f[12:14]!=b'\x88\xbf': return 'other'+f[12:14].hex()
    ty=f[14]
    if ty==3:
        s=seg(f)
        if 'type' in s: return f"data/{T.get(s['type'])}:{s['dp'] if s['dp']<10 else s['sp']}"
        return 'data/port'+str(s.get('dp'))
    return {1:'discover',2:'discover-resp',4:'seqerr',5:'hello'}.get(ty,str(ty))
sel=[x for x in F if 1798839300<=x[0]<=1798840200]
prev=None; agentother=0
for t,f in sel:
    me=f[6:12].hex()==A; r=f[12:14]==b'\x88\xbf'
    if me and not r: agentother+=1
    if me and r:
        if prev and t-prev>1.5: print('silent',hm(prev),'to',hm(t),round(t-prev,3),'non-RoMON from agent',agentother,'inbound',dict(inb),'next:',kind(f))
        prev=t; inb=Counter(); agentother=0
    elif not me: inb[kind(f)+('*' if f[0]&1 else '')]+=1
