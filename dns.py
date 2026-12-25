import asyncio,random,struct,sys,json
L=[l for l in open('liste.txt').read().split('\n')[1:] if l]
def q(n,t=1):
    i=random.randrange(65536);return i,struct.pack('>6H',i,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in n.split('.'))+b'\0'+struct.pack('>2H',t,1)
class P(asyncio.DatagramProtocol):
    def __init__(s):s.w={}
    def datagram_received(s,d,a):
        f=s.w.pop(struct.unpack('>H',d[:2])[0],None)
        if f and not f.done():f.set_result((d[3]&15,struct.unpack('>H',d[6:8])[0]))
async def main():
    loop=asyncio.get_running_loop();ends=[]
    for s in('8.8.8.8','9.9.9.10','1.1.1.1'):ends.append(await loop.create_datagram_endpoint(P,remote_addr=(s,53)))
    sem=asyncio.Semaphore(60);res={}
    async def ask(n,t,k):
        for z in range(4):
            tr,p=ends[(k+z)%3];i,b=q(n,t);f=loop.create_future();p.w[i]=f;tr.sendto(b)
            try:
                r=await asyncio.wait_for(f,3)
                if r[0] in(0,3):return r
            except asyncio.TimeoutError:p.w.pop(i,None)
        return (99,0)
    async def one(k,l):
        async with sem:
            r=await ask(l[2:],1,k)
            if r[0]==0 and r[1]==0:
                r6=await ask(l[2:],28,k);r=(0,r6[1])
            res[l]=r
    await asyncio.gather(*[one(k,l) for k,l in enumerate(L)])
    e=[l for l in L if l[0]=='e'];s=[l for l in L if l[0]=='s']
    for nm,g in(('exactes',e),('domaines',s)):
        print('BILAN',nm,len(g),'repond',sum(res[l][0]==0 and res[l][1]>0 for l in g),'vide',sum(res[l][0]==0 and res[l][1]==0 for l in g),'inexistant',sum(res[l][0]==3 for l in g),'echec',sum(res[l][0]==99 for l in g))
    print('MORTS '+json.dumps([l for l in L if res[l][0]==3]))
asyncio.run(main())
