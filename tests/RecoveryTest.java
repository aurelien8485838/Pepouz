package fr.bloquepub.app;
import java.io.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
public final class RecoveryTest {
 static int checks;
 static void ok(boolean b){if(!b)throw new AssertionError("Recovery "+(checks+1));checks++;}
 static void fails(Resolver r,byte[] q)throws Exception{try{r.resolve(q);throw new AssertionError("Expected failure");}catch(IOException expected){ok(true);}}
 public static void main(String[] args)throws Exception{
 byte[] q=NetworkTest.query();AtomicLong clock=new AtomicLong();AtomicInteger calls=new AtomicInteger();AtomicBoolean down=new AtomicBoolean(true);
 Resolver r=new Resolver(x->{calls.incrementAndGet();if(down.get())throw new IOException();return NetworkTest.answer(x,10);},clock::get);
 for(int i=0;i<3;i++)fails(r,q);ok(calls.get()==3);for(int i=0;i<20;i++)fails(r,q);ok(calls.get()==3);ok(!r.isHealthy());ok(!r.prolongedOutage());clock.set(5000);fails(r,q);ok(calls.get()==4);clock.set(30000);ok(r.prolongedOutage());// Even during a prolonged upstream outage a denied domain is answered locally.
 NetworkDiagnostics stats=new NetworkDiagnostics();
 int before=calls.get();
 for(int channel:new int[]{NetworkDiagnostics.UDP4,NetworkDiagnostics.UDP6,NetworkDiagnostics.TCP4,NetworkDiagnostics.TCP6}){
 byte[] denied=DnsPolicy.resolve(q,name->true,r,stats,channel,clock::get);ok((denied[3]&15)==3);ok(calls.get()==before);ok(r.prolongedOutage());}
 down.set(false);r.resolve(q);ok(r.isHealthy());ok(!r.prolongedOutage());ok(calls.get()==5);r.resolve(q);ok(calls.get()==5);r.networkChanged();r.resolve(q);ok(calls.get()==6);
 DnsCache c=new DnsCache(2,8192,clock::get);c.put(q,NetworkTest.answer(q,2));clock.incrementAndGet();ok(DnsCache.u32(c.get(q),q.length+6)==1);clock.addAndGet(1000);ok(c.get(q)==null);c.put(q,NetworkTest.answer(q,0x80000000L));ok(c.size()==0);c.put(q,NetworkTest.answer(q,10));clock.decrementAndGet();ok(c.get(q)==null);
 // Cache lookup borrows the query only during get; stored keys remain independent.
 byte[] original=NetworkTest.query();byte[] mutable=original.clone();DnsCache keys=new DnsCache(2,8192,clock::get);
 keys.put(mutable,NetworkTest.answer(mutable,10));mutable[12]^=1;
 byte[] changedId=original.clone();changedId[0]^=0x55;changedId[1]^=0x33;
 byte[] hit=keys.get(changedId);ok(hit!=null);ok(hit[0]==changedId[0]&&hit[1]==changedId[1]);
 ok(keys.get(mutable)==null);ok(keys.size()==1);hit[hit.length-1]^=1;ok(java.util.Arrays.equals(keys.get(original),NetworkTest.answer(original,10)));
 for(int id=0;id<256;id++){changedId[0]=(byte)id;changedId[1]=(byte)(255-id);hit=keys.get(changedId);ok(hit!=null&&hit[0]==changedId[0]&&hit[1]==changedId[1]);}
 keys.put(changedId,NetworkTest.answer(changedId,10));ok(keys.size()==1);keys.clear();ok(keys.get(original)==null);
 AtomicInteger n=new AtomicInteger();CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);Resolver racing=new Resolver(x->{if(n.incrementAndGet()<=3)throw new IOException();entered.countDown();try{release.await();}catch(InterruptedException e){throw new InterruptedIOException();}return NetworkTest.answer(x,5);},clock::get);for(int i=0;i<3;i++)fails(racing,q);clock.addAndGet(5000);ExecutorService pool=Executors.newSingleThreadExecutor();try{Future<byte[]> f=pool.submit(()->racing.resolve(q));ok(entered.await(2,TimeUnit.SECONDS));fails(racing,q);ok(n.get()==4);release.countDown();ok(f.get(2,TimeUnit.SECONDS)!=null);ok(racing.isHealthy());}finally{release.countDown();pool.shutdownNow();}
 Resolver servfail=new Resolver(x->Dns.error(x,Dns.question(x),2),clock::get);for(int i=0;i<5;i++)ok((servfail.resolve(q)[3]&15)==2);ok(servfail.isHealthy());
 // A late failure from a superseded recovery probe must not unlock a newer probe.
 AtomicLong time=new AtomicLong();AtomicInteger attempts=new AtomicInteger();
 CountDownLatch normalEntered=new CountDownLatch(1),normalRelease=new CountDownLatch(1),oldEntered=new CountDownLatch(1),oldRelease=new CountDownLatch(1),newEntered=new CountDownLatch(1),newRelease=new CountDownLatch(1);
 Resolver superseded=new Resolver(x->{int call=attempts.incrementAndGet();try{
     if(call==1){normalEntered.countDown();if(!normalRelease.await(5,TimeUnit.SECONDS))throw new IOException("timeout normal");return NetworkTest.answer(x,0);}
     if(call==5){oldEntered.countDown();if(!oldRelease.await(5,TimeUnit.SECONDS))throw new IOException("timeout old");throw new IOException("old probe failed");}
     if(call==9){newEntered.countDown();if(!newRelease.await(5,TimeUnit.SECONDS))throw new IOException("timeout new");return NetworkTest.answer(x,0);}
 }catch(InterruptedException e){Thread.currentThread().interrupt();throw new InterruptedIOException();}throw new IOException("synthetic outage");},time::get);
 ExecutorService parallel=Executors.newFixedThreadPool(3);
 try{
     Future<byte[]> normal=parallel.submit(()->superseded.resolve(q));ok(normalEntered.await(2,TimeUnit.SECONDS));
     for(int i=0;i<3;i++)fails(superseded,q);time.set(5000);
     Future<Boolean> old=parallel.submit(()->{try{superseded.resolve(q);return false;}catch(IOException e){return true;}});ok(oldEntered.await(2,TimeUnit.SECONDS));
     normalRelease.countDown();ok(normal.get(2,TimeUnit.SECONDS)!=null);ok(superseded.isHealthy());
     for(int i=0;i<3;i++)fails(superseded,q);time.set(10000);
     Future<byte[]> newer=parallel.submit(()->superseded.resolve(q));ok(newEntered.await(2,TimeUnit.SECONDS));
     oldRelease.countDown();ok(old.get(2,TimeUnit.SECONDS));time.set(15000);
     fails(superseded,q);ok(attempts.get()==9); // no extra upstream call while the newer probe is pending
     newRelease.countDown();ok(newer.get(2,TimeUnit.SECONDS)!=null);ok(superseded.isHealthy());
 }finally{normalRelease.countDown();oldRelease.countDown();newRelease.countDown();parallel.shutdownNow();}
 // Repeated failed recovery probes use bounded backoff. No periodic network
 // activity is introduced; network change immediately removes the old cooldown.
 AtomicLong backoffTime=new AtomicLong();AtomicInteger backoffCalls=new AtomicInteger();
 AtomicBoolean reachable=new AtomicBoolean(false);
 Resolver backoff=new Resolver(x->{backoffCalls.incrementAndGet();if(!reachable.get())throw new IOException();return NetworkTest.answer(x,5);},backoffTime::get);
 for(int i=0;i<3;i++)fails(backoff,q);
 for(long delay:new long[]{5000,10000,20000,40000,40000}){
     int oldCalls=backoffCalls.get();
     backoffTime.addAndGet(delay-1);
     for(int i=0;i<20;i++)fails(backoff,q);
     ok(backoffCalls.get()==oldCalls);
     backoffTime.incrementAndGet();fails(backoff,q);ok(backoffCalls.get()==oldCalls+1);
 }
 reachable.set(true);
 int beforeChange=backoffCalls.get();fails(backoff,q);ok(backoffCalls.get()==beforeChange);
 backoff.networkChanged();ok(backoff.resolve(q)!=null);ok(backoff.isHealthy());
 ok(backoffCalls.get()==beforeChange+1);
 System.out.println(checks+" assertions de reprise OK");
 }
}
