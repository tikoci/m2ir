# cspell:ignore mktime kbit 
import os; from romon import *; from datetime import datetime; from collections import defaultdict
D=os.path.expanduser('~/.local/state/m2ir-romon-r6b/captures/')
def per(path,mac,lo,hi):
    b=defaultdict(int)
    for t,f in frames(path):
        if f[6:12].hex()==mac and lo<=t<hi: b[int(t)]+=len(f)
    return b
import time
def ts(h,m,s): return time.mktime((2027,1,1,h,m,s,0,0,-1))
p=D+'r6b-target-ether2-20270101T210256Z.pcap'
b=per(p,'0221e4dde999',ts(13,8,0),ts(13,59,59))
v=sorted(b.values())
print('seconds with >100kB from target ether2:',sum(x>100000 for x in v),'max kbit/s',v[-1]*8/1000,'top10',[round(x*8/1000) for x in v[-10:]])
# sustained: longest windows
ks=sorted(b); 
for (h1,m1,s1,n) in [(13,16,38,3),(13,17,4,5),(13,47,32,10),(13,57,58,18),(13,38,5,25)]:
    a=int(ts(h1,m1,s1)); print(h1,m1,s1,[round(b.get(a+i,0)*8/1000) for i in range(n)],'kbit/s')
