# cspell:ignore seg isn 
import sys; from romon import *
# per WinBox stream: end side, silence of target's NEW data, silence of agent's NEW data, longest silence survived
path=sys.argv[1]; cur={}; S=[]
for t,f in frames(path):
    s=seg(f)
    if not s or 'type' not in s or 4 not in(s['sp'],s['dp']): continue
    A=s['dp']==4; port=s['sp'] if A else s['dp']
    k=(port)
    if A and s['type']==0:
        if k not in cur or cur[k]['isn']!=s['seq']:
            cur[k]=dict(isn=s['seq'],port=port,t0=t,lt=None,la=None,seenT=set(),seenA=set(),mx=0,end=None); S.append(cur[k])
    x=cur.get(k)
    if not x or x['end']: continue
    if s['type']==2:
        q='seenA' if A else 'seenT'
        if s['seq'] not in x[q]:
            x[q].add(s['seq'])
            if A: x['la']=t
            else:
                if x['lt']: x['mx']=max(x['mx'],t-x['lt'])
                x['lt']=t
    if s['type'] in(4,5):
        x['end']=(t,'agent' if A else 'target',T[s['type']])
print(path.split('/')[-1],'streams',len(S))
sw=[(x['end'][0],x['end'][0]-x['lt'],x) for x in S if x['end'] and x['end'][1]=='agent' and x['end'][2]=='close' and x['lt'] and x['end'][0]-x['lt']>60]
sw.sort(key=lambda a:a[0]); g=[]
for t,si,x in sw:
    if g and t-g[-1][0]<5: g[-1][1].append(si)
    else: g.append([t,[si]])
p=None
for t,l in g:
    print(f"{t:.3f} after-prev={'' if p is None else round(t-p,3)} /60={'' if p is None else round((t-p)/60,4)} n={len(l)} silent {min(l):.3f}..{max(l):.3f}"); p=t
print('longest silence survived by target-data', max(x['mx'] for x in S))
if len(S)<60 or '-v' in sys.argv:
    for x in S:
        e=x['end']; print(f"port {x['port']} open {x['t0']:.3f}", (f"end {e[0]:.3f} {e[1]} {e[2]} lived {e[0]-x['t0']:.2f} sinceT {e[0]-x['lt'] if x['lt'] else -1:.3f} sinceA {e[0]-x['la'] if x['la'] else -1:.3f}") if e else 'no end', f"mx {x['mx']:.1f}")
