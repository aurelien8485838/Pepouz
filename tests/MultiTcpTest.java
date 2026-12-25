package fr.pepouz.app;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
public final class MultiTcpTest {
 static int checks;
 static void ok(boolean b){checks++;if(!b)throw new AssertionError("check "+checks);}
 static class Fake implements MultiTcpTransport.Engine{
    final int[] state=new int[4];final Map<Integer,byte[]> inputs=new HashMap<>();final Map<Integer,ByteArrayOutputStream> outputs=new HashMap<>();int finishes,aborts;boolean stopped;
    public int start(int f,long seed){return 0;}public int stop(){stopped=true;return 0;}public int offer(byte[] b){return 1;}public int poll(long m){return 0;}public byte[] take(){return new byte[0];}
    public int state(int s){return state[s];}public byte[] read(int s){byte[] b=inputs.remove(s);return b==null?new byte[0]:b;}
    public int write(int s,byte[] b){int n=Math.min(3,b.length);outputs.computeIfAbsent(s,k->new ByteArrayOutputStream()).write(b,0,n);return n;}
    public int abort(int s){aborts++;state[s]=3;return 0;}public int relisten(int s){state[s]=0;return 0;}
    public int finish(int s){finishes++;state[s]=4;return 0;}
 }
 static byte[] query(int id){return new byte[]{(byte)id,2,1,0,0,1,0,0,0,0,0,0,1,97,0,0,1,0,1};}
 static byte[] packet(int family){int h=family==4?20:40;byte[] b=new byte[h+20];byte[] server=family==4?Packet.SERVER:Packet.SERVER6;int src=family==4?12:8,dst=family==4?16:24;
    System.arraycopy(server,0,b,src,server.length);b[src+server.length-1]=1;System.arraycopy(server,0,b,dst,server.length);
    if(family==4){b[0]=0x45;Dns.put(b,2,b.length);b[8]=64;b[9]=6;Dns.put(b,10,Packet.checksum(b,0,20,0));}else{b[0]=0x60;Dns.put(b,4,20);b[6]=6;b[7]=64;}
    Dns.put(b,h,40000);Dns.put(b,h+2,53);b[h+12]=0x50;b[h+13]=2;Dns.put(b,h+14,4096);int sum=26;for(int i=src;i<dst+server.length;i+=2)sum+=Dns.u16(b,i);Dns.put(b,h+16,Packet.checksum(b,h,20,sum));return b;
 }
 public static void main(String[] args)throws Exception{
    AtomicLong time=new AtomicLong();Fake f=new Fake();Map<Long,Long> requests=new HashMap<>();Map<Long,byte[]> queries=new HashMap<>();
    MultiTcpTransport t=new MultiTcpTransport(f,4,123,(c,r,q)->{requests.put(c,r);queries.put(c,q);},time::get);
    for(int i=0;i<4;i++){f.state[i]=1;f.inputs.put(i,TcpDnsFraming.encode(query(i+1)));}
    ok(t.poll(0));ok(queries.size()==4);for(long id=1;id<=4;id++){ok(queries.get(id)[0]==id);ok(t.reply(id,requests.get(id),Dns.error(queries.get(id),Dns.question(queries.get(id)),3)));}
    for(int i=0;i<20;i++)t.poll(i+1);for(int i=0;i<4;i++){byte[] q=query(i+1);ok(Arrays.equals(f.outputs.get(i).toByteArray(),TcpDnsFraming.encode(Dns.error(q,Dns.question(q),3))));}
    f.state[0]=2;t.poll(21);ok(f.finishes==1);ok(f.state[0]==4);ok(!t.reply(1,requests.get(1L),query(1)));
    f.state[0]=3;t.poll(22);ok(f.state[0]==0);f.state[0]=1;f.inputs.put(0,TcpDnsFraming.encode(query(5)));t.poll(23);ok(queries.containsKey(5L));ok(!t.reply(1,requests.get(1L),query(1)));ok(t.reply(5,requests.get(5L),Dns.error(query(5),Dns.question(query(5)),3)));
    t.close();ok(f.stopped);ok(f.aborts==4);
    // A FIN after a truncated prefix or body must release the slot immediately,
    // but FIN after a complete query must preserve the asynchronous reply.
    for(int family:new int[]{4,6}){
        Fake eof=new Fake();AtomicLong clock=new AtomicLong();Map<Long,Long> pending=new HashMap<>();
        MultiTcpTransport tr=new MultiTcpTransport(eof,family,123,(c,r,q)->pending.put(c,r),clock::get);
        byte[] full=TcpDnsFraming.encode(query(7));
        eof.state[0]=2;eof.inputs.put(0,Arrays.copyOf(full,1));
        eof.state[1]=2;eof.inputs.put(1,Arrays.copyOf(full,full.length-1));
        eof.state[2]=2;eof.inputs.put(2,full);
        tr.poll(0);ok(eof.aborts==0);ok(eof.finishes==0);ok(pending.size()==1);
        tr.poll(1);ok(eof.aborts==2);ok(eof.finishes==0);ok(tr.activeSessions()==1);
        ok(tr.reply(3,pending.get(3L),Dns.error(query(7),Dns.question(query(7)),3)));
        for(int tick=2;tick<30;tick++)tr.poll(tick);
        ok(eof.finishes==1);ok(tr.activeSessions()==0);
        ok(Arrays.equals(eof.outputs.get(2).toByteArray(),TcpDnsFraming.encode(Dns.error(query(7),Dns.question(query(7)),3))));
        tr.close();
    }
    for(int family:new int[]{4,6}){byte[] p=packet(family);ok(TcpIpPacket.family(p,p.length)==family);ok(TcpIpPacket.family(p,p.length-1)==0);byte[] bad=p.clone();bad[bad.length-1]++;ok(TcpIpPacket.family(bad,bad.length)==0);bad=p.clone();bad[family==4?19:39]=3;ok(TcpIpPacket.family(bad,bad.length)==0);bad=p.clone();bad[family==4?23:43]=54;ok(TcpIpPacket.family(bad,bad.length)==0);}
    ok(TcpIpPacket.family(null,0)==0);ok(TcpIpPacket.family(new byte[1501],1501)==0);
    Random rand=new Random(13);for(int i=0;i<20000;i++){byte[] b=new byte[rand.nextInt(1600)];rand.nextBytes(b);TcpIpPacket.family(b,b.length);}
    // Real worker thread + fake native transport. Validate bounded ownership and shutdown.
    CountDownLatch offered=new CountDownLatch(1);AtomicReference<Throwable> error=new AtomicReference<>();Fake workerEngine=new Fake(){@Override public int offer(byte[] b){offered.countDown();return 1;}};
    TcpVpnWorker w=new TcpVpnWorker(4,workerEngine,Runnable::run,q->q,b->{},()->true,error::set,()->System.nanoTime()/1000000);
    try{ok(!w.offer(packet(6),60));ok(w.offer(packet(4),40));ok(offered.await(3,TimeUnit.SECONDS));}finally{w.close();}
    ok(w.awaitStop(3000));ok(workerEngine.stopped);ok(error.get()==null);ok(!w.offer(packet(4),40));
    // Resolver rejection and queue expiration must emit SERVFAIL, never call the upstream,
    // and be visible on the correct diagnostic channel.
    for(boolean expire:new boolean[]{false,true}){
        int family=expire?6:4,channel=NetworkDiagnostics.channel(true,family);
        NetworkDiagnostics stats=new NetworkDiagnostics();AtomicLong now=new AtomicLong();
        AtomicInteger calls=new AtomicInteger();AtomicReference<Runnable> deferred=new AtomicReference<>();
        AtomicReference<Throwable> failure=new AtomicReference<>();CountDownLatch queued=new CountDownLatch(1),written=new CountDownLatch(1);
        byte[] q=query(19),expected=TcpDnsFraming.encode(Dns.error(q,Dns.question(q),2));
        Fake engine=new Fake(){@Override public int write(int slot,byte[] b){int n=super.write(slot,b);if(outputs.get(slot).size()>=expected.length)written.countDown();return n;}};
        engine.state[0]=1;engine.inputs.put(0,TcpDnsFraming.encode(q));
        Executor executor=task->{if(!expire)throw new RejectedExecutionException("test");deferred.set(task);queued.countDown();};
        TcpVpnWorker worker=new TcpVpnWorker(family,engine,executor,query->{calls.incrementAndGet();return query;},b->{},()->true,failure::set,now::get,stats);
        try{
            if(expire){ok(queued.await(3,TimeUnit.SECONDS));now.set(TcpVpnWorker.PATIENCE_MS+1);deferred.get().run();}
            ok(written.await(5,TimeUnit.SECONDS));ok(calls.get()==0);
            ok(Arrays.equals(engine.outputs.get(0).toByteArray(),expected));
            NetworkDiagnostics.Snapshot snap=stats.snapshot();ok(snap.rows[channel][5]==1);ok(snap.rows[channel][6]==0);ok(snap.sessions[family==4?0:1]==1);
        }finally{worker.close();}
        ok(worker.awaitStop(3000));ok(failure.get()==null);ok(stats.snapshot().sessions[family==4?0:1]==0);
    }
    System.out.println("Multi TCP + routing: "+checks+" assertions OK; 20000 random IP inputs");
 }
}
