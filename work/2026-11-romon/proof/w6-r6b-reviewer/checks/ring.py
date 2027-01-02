# cspell:ignore seg 
import os,glob; from romon import *; from collections import Counter
D=os.path.expanduser('~/.local/state/m2ir-romon-r6b/captures/')
for p in sorted(glob.glob(D+'*220020Z.pcap')):
    big=Counter(); c=Counter()
    for t,f in frames(p):
        if f[12:14]!=b'\x88\xbf': continue
        s=seg(f)
        if s is None: c['type',f[14]]+=1; continue
        if s.get('frag'): c['frag']+=1; continue
        c[s['sp'],s['dp'],s.get('type')]+=1
        if s.get('type')==2: big[(s['sp'],s['dp'],len(s['data']),len(f),s['hc'])]+=1
    print(os.path.basename(p),c.most_common(8),'\n    ',sorted(big.items(),key=lambda x:-x[0][2])[:3])
