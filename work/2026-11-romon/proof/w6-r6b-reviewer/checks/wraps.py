# cspell:ignore pkl ackmax lastack lastdata unacked 
import pickle; from datetime import datetime
S=pickle.load(open('t.pkl','rb'))
H=2**32
def d(x,y): return ((x-y+2**31)%H)-2**31
for x in S:
    if x['k'][3]!=3 or not x['acc'] or not x['k'][0].startswith('0299'): continue
    if x['t0']<1798838700: continue   # wrap part starts 13:25
    acc=x['acc']; near=H-acc<450000
    tm=datetime.fromtimestamp(x['t0']).strftime('%H:%M:%S')
    if not('13:25'<=tm<'13:34' or '13:51:30'<=tm<'14:00'): continue
    D={} ; ackmax=0; lastack=None; nr=0
    for (t,up,ty,seq,ack,data,em,hc) in x['rows']:
        if not up and ty==2 and data: D.setdefault(d(seq,acc),[]).append((t-x['t0'],data))
        if up and ty==3:
            a=d(ack,acc)
            if a>ackmax: ackmax=a; lastack=t-x['t0']
    w=H-acc
    if not D: print(tm,"no data",len(x["rows"])); continue
    missing=[q for q in D if q>=ackmax]
    top=max(q+v[0][1] for q,v in D.items())
    rs=[t-x['t0'] for (t,up,ty,*_) in x['rows'] if not up and ty==5]
    cl=[(round(t-x['t0'],2),'us' if up else 'target') for (t,up,ty,*_) in x['rows'] if ty==4]
    hole=sorted(D.get(ackmax,[])) ; 
    lastdata=max(v[-1][0] for v in D.values())
    print(tm,'near' if near else 'far ',f"to2^32={w if near else '-':>7} acked={ackmax:>7} (rel wrap {ackmax-w if near else '-'}) sent-up-to={top} lastack={lastack:.2f} lastdata={lastdata:.2f} sends of 1st unacked={[round(a,2) for a,_ in hole]} len={hole[0][1] if hole else None} reset@{rs[:1]} n={len(rs)} closes={cl}")
