package fr.pepouz.app;

import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/** Deterministic raw-IP integration test: Java adapter -> JNI -> smoltcp ->
 * four simulated TCP peers per family -> DNS callback -> framed reply. No Android,
 * Internet, actual advertisements or external DNS service required. */
public final class NativeSelfTest {
    private static void require(boolean value,String what){if(!value)throw new AssertionError(what);}
    private static int i32(byte[] b,int at){return (b[at]&255)<<24|(b[at+1]&255)<<16|(b[at+2]&255)<<8|(b[at+3]&255);}
    private static void put32(byte[] b,int at,int v){b[at]=(byte)(v>>>24);b[at+1]=(byte)(v>>>16);b[at+2]=(byte)(v>>>8);b[at+3]=(byte)v;}
    private static byte[] query(int id){return new byte[]{(byte)(id>>>8),(byte)id,1,0,0,1,0,0,0,0,0,0,1,97,0,0,1,0,1};}
    private static byte[] join(byte[] a,byte[] b){byte[] out=Arrays.copyOf(a,a.length+b.length);System.arraycopy(b,0,out,a.length,b.length);return out;}
    private static final class Peer {
        final int family,port,initial;final byte[] query,frame,expected;
        int seq,ack;boolean connected,finished,finSent;
        final ByteArrayOutputStream data=new ByteArrayOutputStream();
        Peer(int family,int port,int id,boolean pipeline){
            this.family=family;this.port=port;this.initial=10000+port*3;seq=initial;query=query(id);
            byte[] first=TcpDnsFraming.encode(query),answer=TcpDnsFraming.encode(Dns.error(query,Dns.question(query),3));
            byte[] next=query(id+100);
            frame=pipeline?join(first,TcpDnsFraming.encode(next)):first;
            expected=pipeline?join(answer,TcpDnsFraming.encode(Dns.error(next,Dns.question(next),3))):answer;
        }
        byte[] segment(int flags,byte[] payload){
            int h=family==4?20:40;byte[] b=new byte[h+20+payload.length];byte[] server=family==4?Packet.SERVER:Packet.SERVER6;int src=family==4?12:8,dst=family==4?16:24;
            System.arraycopy(server,0,b,src,server.length);b[src+server.length-1]=1;System.arraycopy(server,0,b,dst,server.length);
            if(family==4){b[0]=0x45;Dns.put(b,2,b.length);b[8]=64;b[9]=6;Dns.put(b,10,Packet.checksum(b,0,20,0));}else{b[0]=0x60;Dns.put(b,4,b.length-40);b[6]=6;b[7]=64;}
            Dns.put(b,h,port);Dns.put(b,h+2,53);put32(b,h+4,seq);put32(b,h+8,ack);b[h+12]=0x50;b[h+13]=(byte)flags;Dns.put(b,h+14,4096);System.arraycopy(payload,0,b,h+20,payload.length);
            int sum=6+b.length-h;for(int i=src;i<dst+server.length;i+=2)sum+=Dns.u16(b,i);Dns.put(b,h+16,Packet.checksum(b,h,b.length-h,sum));
            require(TcpIpPacket.family(b,b.length)==family,"test packet rejected");return b;
        }
        void syn(MultiTcpTransport tcp)throws Exception {require(tcp.offer(segment(2,new byte[0])),"SYN queue");seq++;}
        void receive(MultiTcpTransport tcp,byte[] b)throws Exception {
            int h=family==4?((b[0]&15)*4):40;int flags=b[h+13]&255;int serverSeq=i32(b,h+4);int offset=h+((b[h+12]&255)>>>4)*4;
            require((flags&4)==0,"unexpected RST for port "+port);require(Dns.u16(b,h)==53,"source port");require(offset<=b.length,"TCP header");
            if(!connected){require((flags&0x12)==0x12,"SYN ACK");require(i32(b,h+8)==seq,"SYN ack value");ack=serverSeq+1;connected=true;require(tcp.offer(segment(0x10,new byte[0])),"ACK queue");require(tcp.offer(segment(0x18,frame)),"query queue");seq+=frame.length;return;}
            int n=b.length-offset;
            if(n>0){require(serverSeq==ack,"out-of-order response");data.write(b,offset,n);ack+=n;require(data.size()<=expected.length,"response too large");}
            if((flags&1)!=0){require(data.size()==expected.length,"premature FIN");require(serverSeq+n==ack,"FIN sequence");ack++;finished=true;}
            if(n>0||(flags&1)!=0)require(tcp.offer(segment(0x10,new byte[0])),"data ACK queue");
            if(!finSent&&data.size()==expected.length){require(Arrays.equals(data.toByteArray(),expected),"DNS reply mismatch");require(tcp.offer(segment(0x11,new byte[0])),"FIN queue");seq++;finSent=true;}
        }
    }
    private static final class Job {final long c,r;final byte[] q;Job(long c,long r,byte[] q){this.c=c;this.r=r;this.q=q;}}
    static void family(int family,boolean pipeline)throws Exception{
        AtomicLong clock=new AtomicLong();ArrayDeque<Job> jobs=new ArrayDeque<>();Map<Long,Integer> identities=new HashMap<>();Set<Long> requests=new HashSet<>();
        try(MultiTcpTransport tcp=new MultiTcpTransport(MultiTcpTransport.nativeEngine(),family,111+family,(c,r,q)->{int n=identities.merge(c,1,Integer::sum);require(n<=(pipeline?2:1),"connection identity reused");require(requests.add(r),"duplicate request identity");jobs.add(new Job(c,r,q));},clock::get)){
            for(int round=0;round<2;round++){
                Map<Integer,Peer> peers=new HashMap<>();for(int i=0;i<4;i++){Peer p=new Peer(family,41000+round*10+i,round*4+i+1,pipeline);peers.put(p.port,p);p.syn(tcp);}
                boolean done=false;
                for(int tick=0;tick<3000;tick++){
                    if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                    long now=clock.addAndGet(5);tcp.poll(now);
                    while(!jobs.isEmpty()){Job j=jobs.remove();require(tcp.reply(j.c,j.r,Dns.error(j.q,Dns.question(j.q),3)),"reply rejected");}
                    for(int i=0;i<16;i++){byte[] b=tcp.take();if(b.length==0)break;int h=family==4?((b[0]&15)*4):40;Peer p=peers.get(Dns.u16(b,h+2));require(p!=null,"unknown peer");p.receive(tcp,b);}
                    if(peers.values().stream().allMatch(p->p.finished)){done=true;break;}
                }
                require(done,"poll budget exhausted family "+family+" round "+round);
                // Process peer's final ACK and re-arm listeners before the next round.
                for(int i=0;i<10;i++){tcp.poll(clock.addAndGet(5));for(int j=0;j<16;j++){byte[] b=tcp.take();if(b.length==0)break;}}
                require(identities.size()==4*(round+1),"connection count");
                require(requests.size()==4*(round+1)*(pipeline?2:1),"request count");
                require(identities.values().stream().allMatch(n->n==(pipeline?2:1)),"requests per connection");
            }
        }
    }
    private static void both(boolean pipeline)throws Exception{
        ExecutorService pool=Executors.newFixedThreadPool(2);
        try{Future<?> v4=pool.submit(()->{try{family(4,pipeline);}catch(Exception e){throw new RuntimeException(e);}});Future<?> v6=pool.submit(()->{try{family(6,pipeline);}catch(Exception e){throw new RuntimeException(e);}});v4.get(30,TimeUnit.SECONDS);v6.get(30,TimeUnit.SECONDS);}finally{pool.shutdownNow();}
        }
    public static void main(String[] args)throws Exception{
        both(false);
        System.out.println("JNI multi TCP OK: 16 DNS exchanges, four simultaneous connections per family, two generations of slots");
        both(true);
        System.out.println("JNI pipeline OK: 32 DNS exchanges, two queued requests per connection, both IP families");
    }
}
