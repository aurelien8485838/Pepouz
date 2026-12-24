package fr.pepouz.app;

import java.io.IOException;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** No real network; generations are identity tokens and never contain domain data. */
public final class RuleCacheGenerationTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("generation "+(checks+1));checks++;}
    private static void stale(Resolver r,byte[] q)throws IOException {
        try{r.resolve(q);throw new AssertionError("Expected obsolete generation");}
        catch(Resolver.RulesChangedException expected){ok(true);}
    }
    private static final class View implements DnsPolicy.RuleView {
        final Object token=new Object(); final boolean deny;
        View(boolean deny){this.deny=deny;}
        public Object generation(){return token;}
        public FilterIndex.Decision decision(String name){return deny?FilterIndex.Decision.SECURITY:FilterIndex.Decision.ALLOW;}
    }
    private static void retry(DnsPolicyCall call)throws IOException {
        try{call.run();throw new AssertionError("Expected obsolete decision");}
        catch(Resolver.RulesChangedException expected){ok(true);}
    }
    interface DnsPolicyCall {byte[] run()throws IOException;}
    private static void boundPolicy(byte[] q, AtomicLong now)throws Exception {
        for(int ch=0;ch<4;ch++){
            final int channel=ch;
            AtomicReference<View> live=new AtomicReference<>(new View(false));
            AtomicInteger calls=new AtomicInteger();
            NetworkDiagnostics stats=new NetworkDiagnostics();
            Resolver r=new Resolver(x->{calls.incrementAndGet();return NetworkTest.answer(x,30);},now::get,()->live.get().generation());
            // Change between initial decision and resolver entry: no upstream call under a mismatched token.
            View old=live.get(); live.set(new View(true)); AtomicInteger reads=new AtomicInteger();
            ok((DnsPolicy.resolveCurrent(q,()->reads.getAndIncrement()==0?old:live.get(),r,stats,ch,now::get)[3]&15)==3);
            ok(calls.get()==0);
            View oldDenied=live.get(); live.set(new View(false));reads.set(0);
            retry(()->DnsPolicy.resolveCurrent(q,()->reads.getAndIncrement()==0?oldDenied:live.get(),r,stats,channel,now::get));
            ok(calls.get()==0);
            // A change after the resolver returns, including a cache hit, invalidates the response even if still allowed.
            ok((DnsPolicy.resolveCurrent(q,live::get,r,stats,ch,now::get)[3]&15)==0);ok(calls.get()==1);
            reads.set(0);
            retry(()->DnsPolicy.resolveCurrent(q,()->{if(reads.incrementAndGet()==2)live.set(new View(false));return live.get();},r,stats,channel,now::get));
            ok(calls.get()==1);
            ok((DnsPolicy.resolveCurrent(q,live::get,r,stats,ch,now::get)[3]&15)==0);ok(calls.get()==2);
            reads.set(0);
            ok((DnsPolicy.resolveCurrent(q,()->{if(reads.incrementAndGet()==2)live.set(new View(true));return live.get();},r,stats,ch,now::get)[3]&15)==3);
            ok(calls.get()==2);
            ok(stats.snapshot().rows[ch][0]==6);ok(stats.snapshot().rows[ch][1]==2);ok(stats.snapshot().rows[ch][2]==2);
        }
    }
    public static void main(String[] args)throws Exception {
        byte[] q=NetworkTest.query(); AtomicReference<Object> generation=new AtomicReference<>(new Object());
        AtomicInteger calls=new AtomicInteger(); AtomicLong now=new AtomicLong();
        NetworkDiagnostics cacheStats=new NetworkDiagnostics();
        Resolver r=new Resolver(x->{calls.incrementAndGet();return NetworkTest.answer(x,30);},now::get,generation::get);
        r.diagnostics(cacheStats);
        r.resolve(q);r.resolve(q);ok(calls.get()==1);ok(cacheStats.snapshot().cacheEntries==1);
        generation.set(new Object());r.resolve(q);ok(calls.get()==2);r.resolve(q);ok(calls.get()==2);
        CountDownLatch started=new CountDownLatch(1),release=new CountDownLatch(1);
        AtomicInteger raceCalls=new AtomicInteger();
        Resolver race=new Resolver(x->{if(raceCalls.incrementAndGet()==1){started.countDown();try{if(!release.await(3,TimeUnit.SECONDS))throw new IOException("timeout");}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(e);}}return NetworkTest.answer(x,30);},now::get,generation::get);
        ExecutorService pool=Executors.newSingleThreadExecutor();try{
            Future<Boolean> f=pool.submit(()->{try{race.resolve(q);return false;}catch(Resolver.RulesChangedException e){return true;}});
            ok(started.await(3,TimeUnit.SECONDS));generation.set(new Object());
            // Populate the new cache while an older response is still in flight.
            race.resolve(q);ok(raceCalls.get()==2);
            release.countDown();ok(f.get(3,TimeUnit.SECONDS));ok(race.isHealthy());
            race.resolve(q);ok(raceCalls.get()==2);
        }finally{release.countDown();pool.shutdownNow();}
        // Force a change in the TTL lookup of an existing hit, before it can return.
        AtomicBoolean duringLookup=new AtomicBoolean(); AtomicInteger hitCalls=new AtomicInteger();
        Resolver hitRace=new Resolver(x->{hitCalls.incrementAndGet();return NetworkTest.answer(x,30);},()->{
            if(duringLookup.getAndSet(false))generation.set(new Object());return now.get();
        },generation::get);
        hitRace.diagnostics(cacheStats);hitRace.resolve(q);duringLookup.set(true);stale(hitRace,q);
        ok(cacheStats.snapshot().cacheEntries==0);ok(hitCalls.get()==1);
        hitRace.resolve(q);ok(hitCalls.get()==2);
        // Force a change during cache insertion, after the first commit check.
        AtomicInteger clockCalls=new AtomicInteger();AtomicInteger putCalls=new AtomicInteger();
        Resolver putRace=new Resolver(x->{putCalls.incrementAndGet();return NetworkTest.answer(x,30);},()->{
            // Resolver without diagnostics: start timestamp then cache insertion timestamp.
            if(clockCalls.incrementAndGet()==2)generation.set(new Object());return now.get();
        },generation::get);
        stale(putRace,q);putRace.resolve(q);ok(putCalls.get()==2);putRace.resolve(q);ok(putCalls.get()==2);
        // A rules change must not reset the upstream outage circuit.
        AtomicInteger failures=new AtomicInteger();Resolver down=new Resolver(x->{failures.incrementAndGet();throw new IOException();},now::get,generation::get);
        for(int i=0;i<3;i++){try{down.resolve(q);throw new AssertionError();}catch(IOException expected){ok(true);}}
        generation.set(new Object());try{down.resolve(q);throw new AssertionError();}catch(IOException expected){ok(true);}
        ok(failures.get()==3);ok(!down.isHealthy());
        // Shared policy returns the new block decision for all four transport channels.
        for(int ch=0;ch<4;ch++){
            AtomicReference<FilterIndex> rules=new AtomicReference<>(new FilterIndex(Set.of(),Set.of()));
            AtomicInteger networkCalls=new AtomicInteger();
            Resolver changed=new Resolver(x->{networkCalls.incrementAndGet();rules.set(new FilterIndex(Set.of(Dns.question(x).name),Set.of()));return NetworkTest.answer(x,30);},now::get,rules::get);
            NetworkDiagnostics stats=new NetworkDiagnostics();
            ok((DnsPolicy.resolve(q,n->rules.get().blocked(n),changed,stats,ch,now::get)[3]&15)==3);
            ok(networkCalls.get()==1);ok(stats.snapshot().rows[ch][1]==1);ok(stats.snapshot().rows[ch][2]==0);
            ok((DnsPolicy.resolve(q,n->rules.get().blocked(n),changed,stats,ch,now::get)[3]&15)==3);
            ok(networkCalls.get()==1);
        }
        // If still permitted after a generation change, never return the obsolete answer.
        Resolver allowed=new Resolver(x->{generation.set(new Object());return NetworkTest.answer(x,30);},now::get,generation::get);
        try{DnsPolicy.resolve(q,n->false,allowed,new NetworkDiagnostics(),0,now::get);throw new AssertionError();}
        catch(Resolver.RulesChangedException expected){ok(true);}
        boundPolicy(q,now);
        // A public allowlist must not bypass a newly published authenticated security layer.
        // Synthetic index only: actual signature/expiry are covered by coordinator/runtime tests.
        byte[] overlap=SelfTest.query("overlap.example",1);
        FilterIndex allowedAd=new FilterIndex(Set.of("overlap.example"),Set.of("overlap.example"));
        FilterIndex securityDeny=FilterIndex.withSecurity(allowedAd,Set.of("overlap.example"),Set.of());
        FilterIndex securityException=FilterIndex.withSecurity(allowedAd,Set.of("overlap.example"),Set.of("overlap.example"));
        for(int ch=0;ch<4;ch++){
            AtomicReference<SecurityRulePublication.State> live=new AtomicReference<>(SecurityRulePublication.State.plain(allowedAd,true,false));
            AtomicInteger requests=new AtomicInteger();
            NetworkDiagnostics stats=new NetworkDiagnostics();
            Resolver r2=new Resolver(x->{requests.incrementAndGet();return NetworkTest.answer(x,30);},now::get,()->live.get().generation());
            ok((DnsPolicy.resolveCurrent(overlap,live::get,r2,stats,ch,now::get)[3]&15)==0);ok(requests.get()==1);
            live.set(SecurityRulePublication.State.plain(securityDeny,true,false));
            ok((DnsPolicy.resolveCurrent(overlap,live::get,r2,stats,ch,now::get)[3]&15)==3);ok(requests.get()==1);
            live.set(SecurityRulePublication.State.plain(securityException,true,false));
            ok((DnsPolicy.resolveCurrent(overlap,live::get,r2,stats,ch,now::get)[3]&15)==0);ok(requests.get()==2);
            ok(stats.snapshot().rows[ch][1]==1);
        }
        System.out.println("Rule cache generations: "+checks+" assertions OK");
    }
}
