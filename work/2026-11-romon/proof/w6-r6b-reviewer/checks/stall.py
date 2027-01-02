# cspell:ignore pkl isn lastd maxr segs unacked maxranges 
# every ssh stream 13:36-13:49: agent's longest RoMON silence inside it while the target sent; target's sends of data past the last ack; what was there when agent resumed
import pickle,os; from romon import *; from datetime import datetime; import bisect
A='023acbd5ab01'
D=os.path.expanduser('~/.local/state/m2ir-romon-r6b/captures/')
tx=[t for t,f in frames(D+'r6b-agent-ether2-20270101T210256Z.pcap') if f[6:12].hex()==A and f[12:14]==b'\x88\xbf']
St=pickle.load(open('t.pkl','rb')); Sa={(x['k'],x['isn']):x for x in pickle.load(open('a.pkl','rb'))}
H=2**32
dd=lambda x,y:((x-y+2**31)%H)-2**31
for x in St:
    if x['k'][3]!=3 or x['k'][0]!=A: continue
    t0,t1=x['t0'],x['t1']; i=bisect.bisect_left(tx,t0); best=(0,0,0)
    while i+1<len(tx) and tx[i]<t1:
        if tx[i+1]-tx[i]>best[0]: best=(tx[i+1]-tx[i],tx[i],tx[i+1])
        i+=1
    g,a,b=best
    acc=x['acc']; ak=max([dd(r[4],acc) for r in x['rows'] if r[1] and r[2]==3 and r[0]<=a+.01] or [0])
    beyond={}
    for r in x['rows']:
        if not r[1] and r[2]==2 and a-.005<r[0]<b and dd(r[3],acc)>=ak: beyond.setdefault(dd(r[3],acc)-ak,[]).append(r[0]-a)
    m=max((len(v) for v in beyond.values()),default=0)
    lastd=max((v[-1] for v in beyond.values()),default=None)
    top=max(beyond,default=None)
    y=Sa.get((x['k'],x['isn'])); got=sum(1 for r in (y['rows'] if y else []) if not r[1] and r[2]==2 and a<r[0]<b)
    first=beyond.get(0)
    nr=sum(1 for r in x['rows'] if not r[1] and r[2]==5)
    resp=[r[0]-b for r in x['rows'] if r[0]>b-.001 and not r[1] and r[2] in(5,4)][:1]
    maxr=max((len(r[5])//8 for r in x['rows'] if r[1] and r[2]==3),default=0)
    print(datetime.fromtimestamp(t0).strftime('%H:%M:%S'),f"life {t1-t0:.1f} silence {g:.3f} beyond: segs {len(beyond)} furthest {top} max-sends {m} last {lastd and round(lastd,2)} first-unacked sends {[round(v,2) for v in first] if first else None} data arriving at agent meanwhile {got} resets {nr} first {resp} maxranges {maxr}")
