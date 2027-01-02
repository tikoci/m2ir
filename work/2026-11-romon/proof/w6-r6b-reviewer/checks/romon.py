# cspell:ignore seg emac 
# own parser, from physical/romon.yaml
import struct
def frames(path, start=0):
    b=open(path,'rb').read(); m=struct.unpack_from('<I',b,0)[0]
    div={0xa1b2c3d4:1e6,0xa1b23c4d:1e9}[m]; o=24
    while o+16<=len(b):
        s,u,c,w=struct.unpack_from('<IIII',b,o)
        if o+16+c>len(b): break
        yield s+u/div, b[o+16:o+16+c]; o+=16+c
def seg(f):
    """data frame, whole datagram: dict or None"""
    if len(f)<60 or f[12:14]!=b'\x88\xbf' or f[14]!=3: return None
    ln=struct.unpack_from('>H',f,16)[0]; f=f[:ln]
    hc=f[54]; did,piece=struct.unpack_from('>HH',f,56)
    o=60+10*hc+(2 if hc%2==0 else 0)
    r=dict(src=f[42:48].hex(),dst=f[48:54].hex(),hc=hc,hi=f[55],did=did,piece=piece,emac=f[6:12].hex(),len=ln,auth=f[15])
    if piece&1:
        r['frag']=True
        if piece&0xfff8: r['rest']=f[o:]; return r
    sp,dp=struct.unpack_from('>HH',f,o); r['sp'],r['dp']=sp,dp
    p=f[o+4:]
    if (sp in(3,4) or dp in(3,4)) and len(p)>=10:
        r['type'],r['u']=p[0],p[1]; r['seq'],r['ack']=struct.unpack_from('>II',p,2); r['data']=p[10:]
    return r
T={0:'conn',1:'acc',2:'data',3:'ack',4:'close',5:'reset'}
