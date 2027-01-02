# frames of type hello and discovery from the agent's ether2, and the idle agent's longest silences
import os; from romon import *; from collections import Counter; from datetime import datetime
D=os.path.expanduser('~/.local/state/m2ir-romon-r6b/captures/')
h=[];c=Counter();p=None;g=[]
for t,f in frames(D+'r6b-agent-ether2-20270101T210256Z.pcap'):
    if f[6:12].hex()!='023acbd5ab01' or f[12:14]!=b'\x88\xbf': continue
    c[f[14]]+=1
    if f[14]==5: h.append(t)
    if p and t-p>25: g.append((datetime.fromtimestamp(p).strftime('%H:%M:%S'),round(t-p,1)))
    p=t
print('by type',c,'gaps between hellos',[round(b-a,1) for a,b in zip(h,h[1:])][:20]); print('silences over 25 s',g)
