package fr.pepouz.app;

import java.io.IOException;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Deterministic fake persistence and generation races. No real network. */
public final class AdvertisingCounterTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("advertising counter "+(checks+1));checks++;}
    private static final class Store implements AdvertisingCounter.Store {
        volatile long durable;
        volatile int writes;
        volatile boolean fail,throwOnRead,throwOnWrite;
        volatile CountDownLatch started,release;
        Store(long value){durable=value;}
        public long load(){if(throwOnRead)throw new IllegalStateException();return durable;}
        public boolean save(long value){
            writes++;
            if(started!=null){started.countDown();try{if(!release.await(5,TimeUnit.SECONDS))throw new AssertionError("write timeout");}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IllegalStateException(e);}}
            if(throwOnWrite)throw new IllegalStateException();
            if(fail)return false;
            durable=value;return true;
        }
    }
    private static final class Queue implements AdvertisingCounter.Scheduler {
        static final class Task implements AdvertisingCounter.Cancellation {
            final Runnable run;final long delay;boolean cancelled;
            Task(Runnable run,long delay){this.run=run;this.delay=delay;}
            public void cancel(){cancelled=true;}
        }
        volatile Task next;
        int scheduled;
        boolean reject;
        public synchronized AdvertisingCounter.Cancellation schedule(Runnable r,long delay){
            if(reject)throw new RejectedExecutionException();
            if(next!=null&&!next.cancelled)throw new AssertionError("duplicate checkpoint");
            scheduled++;return next=new Task(r,delay);
        }
        synchronized Task take(){Task t=next;next=null;return t;}
        void run(){Task t=take();if(t==null||t.cancelled)throw new AssertionError("missing checkpoint");t.run.run();}
    }
    private static void persistence()throws Exception{
        Store s=new Store(41);Queue q=new Queue();AdvertisingCounter counter=new AdvertisingCounter(s,q);
        ok(counter.total()==41);ok(counter.storageHealthy());ok(q.next==null);
        for(int i=0;i<1000;i++)counter.record();
        ok(counter.total()==1041);ok(s.durable==41);ok(s.writes==0);ok(q.scheduled==1);ok(q.next.delay==AdvertisingCounter.CHECKPOINT_DELAY_MS);
        q.run();ok(s.durable==1041);ok(s.writes==1);ok(q.next==null);
        AdvertisingCounter restarted=new AdvertisingCounter(s,new Queue());ok(restarted.total()==1041);
        counter.record();Queue.Task stale=q.next;counter.checkpointSoon();ok(stale.cancelled);ok(q.next.delay==0);
        stale.run.run();ok(s.writes==1);ok(s.durable==1041);q.run();ok(s.durable==1042);ok(q.next==null);
        counter.checkpointSoon();ok(q.next==null);
        s.fail=true;counter.record();q.run();ok(!counter.storageHealthy());ok(counter.total()==1043);ok(s.durable==1042);ok(q.next.delay==AdvertisingCounter.RETRY_DELAY_MS);
        counter.record();ok(q.next.delay==AdvertisingCounter.RETRY_DELAY_MS);Queue.Task retry=q.next;counter.checkpointSoon();ok(q.next==retry&&!retry.cancelled);s.fail=false;s.throwOnWrite=true;q.run();ok(!counter.storageHealthy());ok(s.durable==1042);ok(q.next.delay==2*AdvertisingCounter.RETRY_DELAY_MS);
        for(int i=0;i<5;i++)q.run();ok(q.next.delay==AdvertisingCounter.MAX_RETRY_DELAY_MS);ok(s.durable==1042);
        s.throwOnWrite=false;q.run();ok(counter.storageHealthy());ok(s.durable==1044);ok(q.next==null);
        // A successful checkpoint resets the backoff for a later independent failure.
        s.fail=true;counter.record();q.run();ok(q.next.delay==AdvertisingCounter.RETRY_DELAY_MS);s.fail=false;q.run();ok(s.durable==1045);ok(counter.storageHealthy());
        q.reject=true;counter.record();ok(counter.total()==1046);ok(!counter.storageHealthy());ok(q.next==null);q.reject=false;counter.checkpointSoon();q.run();ok(s.durable==1046);ok(counter.storageHealthy());
        Store saturated=new Store(Long.MAX_VALUE-1);Queue maxQueue=new Queue();AdvertisingCounter max=new AdvertisingCounter(saturated,maxQueue);max.record();max.record();ok(max.total()==Long.MAX_VALUE);ok(maxQueue.scheduled==1);maxQueue.run();ok(saturated.durable==Long.MAX_VALUE);max.record();ok(maxQueue.next==null);
        Store corrupt=new Store(-5);Queue badQueue=new Queue();AdvertisingCounter bad=new AdvertisingCounter(corrupt,badQueue);bad.record();bad.checkpointSoon();ok(bad.total()==AdvertisingCounter.UNAVAILABLE);ok(!bad.storageHealthy());ok(badQueue.next==null);ok(corrupt.writes==0);
        corrupt.throwOnRead=true;bad=new AdvertisingCounter(corrupt,badQueue);ok(bad.total()==AdvertisingCounter.UNAVAILABLE);ok(corrupt.writes==0);
        // A slow store must not hold the counter lock or lose DNS increments.
        counter.record();s.started=new CountDownLatch(1);s.release=new CountDownLatch(1);
        ExecutorService workers=Executors.newFixedThreadPool(5);
        try{
            Future<?> write=workers.submit(q::run);ok(s.started.await(3,TimeUnit.SECONDS));
            Future<?>[] updates=new Future<?>[4];for(int i=0;i<4;i++)updates[i]=workers.submit(()->{for(int j=0;j<2500;j++)counter.record();});
            for(Future<?> update:updates)update.get(3,TimeUnit.SECONDS);
            ok(counter.total()==11047);ok(q.next==null);ok(s.durable==1046);
            s.release.countDown();write.get(3,TimeUnit.SECONDS);ok(s.durable==1047);ok(q.next!=null);
            s.started=null;s.release=null;q.run();ok(s.durable==11047);ok(q.next==null);ok(counter.storageHealthy());
        }finally{if(s.release!=null)s.release.countDown();workers.shutdownNow();}
    }
    private static SecurityRulePublication.State view(FilterIndex i){return SecurityRulePublication.State.plain(i,true,false);}
    private static void policy()throws Exception{
        Store s=new Store(0);Queue q=new Queue();AdvertisingCounter count=new AdvertisingCounter(s,q);
        byte[] query=NetworkTest.query();String name=Dns.question(query).name;
        FilterIndex allowed=new FilterIndex(Set.of(),Set.of());
        FilterIndex ads=new FilterIndex(Set.of(name),Set.of());
        FilterIndex overlap=FilterIndex.withSecurity(ads,Set.of(name),Set.of());
        FilterIndex adException=FilterIndex.withSecurity(new FilterIndex(Set.of(name),Set.of(name)),Set.of(name),Set.of());
        FilterIndex securityException=FilterIndex.withSecurity(ads,Set.of(name),Set.of(name));
        FilterIndex bothExceptions=FilterIndex.withSecurity(new FilterIndex(Set.of(name),Set.of(name)),Set.of(name),Set.of(name));
        for(int channel=0;channel<4;channel++){
            final int ch=channel;
            long before=count.total();NetworkDiagnostics stats=NetworkDiagnostics.forTunnel(count);
            AtomicReference<SecurityRulePublication.State> live=new AtomicReference<>(view(ads));AtomicInteger upstream=new AtomicInteger();
            Resolver r=new Resolver(x->{upstream.incrementAndGet();return NetworkTest.answer(x,30);},()->1000L,()->live.get().generation());
            ok((DnsPolicy.resolveCurrent(query,live::get,r,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+1);ok(upstream.get()==0);
            live.set(view(overlap));ok((DnsPolicy.resolveCurrent(query,live::get,r,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+1);ok(upstream.get()==0);
            live.set(view(adException));ok((DnsPolicy.resolveCurrent(query,live::get,r,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+1);
            live.set(view(securityException));ok((DnsPolicy.resolveCurrent(query,live::get,r,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+2);
            live.set(view(bothExceptions));ok((DnsPolicy.resolveCurrent(query,live::get,r,stats,ch,()->1000L)[3]&15)==0);ok(count.total()==before+2);ok(upstream.get()==1);
            // Final generation, not initial decision, determines the category.
            SecurityRulePublication.State first=view(ads);live.set(view(overlap));AtomicInteger reads=new AtomicInteger();
            ok((DnsPolicy.resolveCurrent(query,()->reads.getAndIncrement()==0?first:live.get(),r,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+2);
            SecurityRulePublication.State firstSecurity=view(overlap);live.set(view(ads));reads.set(0);
            ok((DnsPolicy.resolveCurrent(query,()->reads.getAndIncrement()==0?firstSecurity:live.get(),r,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+3);
            live.set(view(allowed));reads.set(0);
            try{DnsPolicy.resolveCurrent(query,()->reads.getAndIncrement()==0?first:live.get(),r,stats,ch,()->1000L);throw new AssertionError("stale blocked reply");}catch(Resolver.RulesChangedException expected){ok(true);}
            ok(count.total()==before+3);
            // Generation changes during actual upstream resolution: final ad wins.
            Resolver changed=new Resolver(x->{live.set(view(ads));return NetworkTest.answer(x,30);},()->1000L,()->live.get().generation());
            ok((DnsPolicy.resolveCurrent(query,live::get,changed,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+4);
            // Upstream NXDOMAIN is not an advertising decision.
            live.set(view(allowed));Resolver nx=new Resolver(x->Dns.error(x,Dns.question(x),3),()->1000L,()->live.get().generation());
            ok((DnsPolicy.resolveCurrent(query,live::get,nx,stats,ch,()->1000L)[3]&15)==3);ok(count.total()==before+4);
            try{DnsPolicy.resolveCurrent(new byte[0],live::get,r,stats,ch,()->1000L);throw new AssertionError();}catch(IOException expected){ok(true);}
            ok(count.total()==before+4);ok(stats.advertisingBlocked()==4);ok(stats.blocked()==7);
            // The legacy predicate and direct synthetic test diagnostics must not inflate lifetime.
            DnsPolicy.resolve(query,n->true,r,stats,ch,()->1000L);ok(count.total()==before+4);
            stats.completeClassified(ch,FilterIndex.Decision.ADVERTISING,true,0);ok(count.total()==before+4);
            NetworkDiagnostics synthetic=new NetworkDiagnostics();synthetic.completeClassified(ch,FilterIndex.Decision.ADVERTISING,false,0);ok(synthetic.advertisingBlocked()==1);ok(count.total()==before+4);
        }
        ok(count.total()==16);ok(q.scheduled==1);q.run();ok(s.durable==16);
    }
    public static void main(String[] args)throws Exception{persistence();policy();System.out.println("Advertising counter: "+checks+" assertions OK");}
}
