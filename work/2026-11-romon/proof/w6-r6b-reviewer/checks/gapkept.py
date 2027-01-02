# cspell:ignore pkl 
import pickle; from datetime import datetime; import struct
H=2**32; dd=lambda x,y:((x-y+2**31)%H)-2**31
for x in pickle.load(open('t.pkl','rb')):
    s=datetime.fromtimestamp(x['t0']).strftime('%H:%M:%S')
    if not ('13:28:30'<=s<='13:30:30') or x['k'][3]!=3: continue
    b=x['acc']; 
    acks=[r for r in x['rows'] if r[1] and r[2]==3 and len(r[5])>=8]
    sends={}
    for r in x['rows']:
        if not r[1] and r[2]==2: sends.setdefault(dd(r[3],b),[]).append(r[0])
    many=[(o,len(v),round(v[0]-x['t0'],2),round(v[-1]-x['t0'],2)) for o,v in sorted(sends.items()) if len(v)>3]
    rs=[round(r[0]-x['t0'],3) for r in x['rows'] if r[2]==5]
    print(s,'acks with ranges',len(acks),'max ranges',max((len(r[5])//8 for r in acks),default=0),'segments sent >3 times',many,'resets',rs[:3],'end',round(x['t1']-x['t0'],2))
