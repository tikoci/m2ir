# cspell:ignore isn seg emac 
# all port-3/4 streams in a capture: key=(opener id, peer id, opener port, service, isn)
import sys,os,pickle; from romon import *; from datetime import datetime
path=sys.argv[1]; cur={}; S=[]
for t,f in frames(path):
    s=seg(f)
    if not s or 'type' not in s: continue
    if s['dp'] in(3,4) and not (s['sp'] in (3,4)): up=True; k=(s['src'],s['dst'],s['sp'],s['dp'])
    else: up=False; k=(s['dst'],s['src'],s['dp'],s['sp'])
    if up and s['type']==0 and (k not in cur or cur[k]['isn']!=s['seq']):
        cur[k]=dict(k=k,isn=s['seq'],t0=t,t1=t,n={},acc=None,rows=[]); S.append(cur[k])
    x=cur.get(k)
    if not x: continue
    if s['type']==1: x['acc']=s['seq']
    x['t1']=t; kk=('>' if up else '<')+T.get(s['type'],str(s['type'])); x['n'][kk]=x['n'].get(kk,0)+1
    x['rows'].append((t,up,s['type'],s['seq'],s['ack'],len(s['data']) if s['type']==2 else s['data'],s['emac'],s['hc']))
pickle.dump([x for x in S if len(x['rows'])>6],open(sys.argv[2],'wb'))
print(path[-45:],len(S))
for x in S:
    if len(x['rows'])>6: print(datetime.fromtimestamp(x['t0']).strftime('%H:%M:%S.%f')[:-3],f"{x['t1']-x['t0']:.1f}s",x['k'],'isn',x['isn'],'acc',x['acc'],x['n'])
