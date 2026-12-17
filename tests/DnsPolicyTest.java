package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Exercises the actual shared service policy without Android, network or user data. */
public final class DnsPolicyTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("policy "+(checks+1));checks++;}
    static byte[] query(String domain,int type,int id)throws IOException {
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        o.write(new byte[]{(byte)(id>>>8),(byte)id,1,0,0,1,0,0,0,0,0,0});
        for(String label:domain.split("\\.")){byte[] b=label.getBytes(StandardCharsets.US_ASCII);o.write(b.length);o.write(b);}
        o.write(new byte[]{0,(byte)(type>>>8),(byte)type,0,1});return o.toByteArray();
    }
    static int code(byte[] r){return r[3]&15;}
    static byte[] answer(byte[] q){return Dns.error(q,Dns.question(q),0);}
    static void wireName(DataOutputStream d,String name)throws IOException {
        for(String label:name.split("\\.")){d.writeByte(label.length());d.writeBytes(label);}d.writeByte(0);
    }
    static byte[] aliases(byte[] q,String[][] links)throws IOException {
        byte[] base=answer(q);Dns.put(base,6,links.length);
        ByteArrayOutputStream o=new ByteArrayOutputStream();o.write(base);DataOutputStream d=new DataOutputStream(o);
        for(String[] pair:links){
            if(pair[0].equals(Dns.question(q).name))d.writeShort(0xc00c);else wireName(d,pair[0]);
            d.writeShort(5);d.writeShort(1);d.writeInt(30);
            ByteArrayOutputStream target=new ByteArrayOutputStream();wireName(new DataOutputStream(target),pair[1]);
            d.writeShort(target.size());d.write(target.toByteArray());
        }return o.toByteArray();
    }
    static void aliasTests()throws Exception {
        byte[] q=query("news.example",1,42);Object generation=new Object();
        DnsPolicy.RuleView view=new DnsPolicy.RuleView(){public Object generation(){return generation;}
            public FilterIndex.Decision decision(String name){return name.equals("ads.example")?FilterIndex.Decision.ADVERTISING:name.equals("bad.example")?FilterIndex.Decision.SECURITY:FilterIndex.Decision.ALLOW;}};
        String[][][] cases={{{"news.example","ads.example"}},{{"relay.example","bad.example"},{"news.example","relay.example"}},{{"news.example","ads.example"},{"ads.example","bad.example"}},{{"other.example","bad.example"},{"news.example","safe.example"}},{{"news.example","safe.example"}}};
        int[] codes={3,3,3,0,0};
        for(int i=0;i<cases.length;i++){
            byte[] raw=aliases(q,cases[i]);AtomicInteger calls=new AtomicInteger();
            Resolver r=new Resolver(x->{calls.incrementAndGet();return raw.clone();},()->0L,()->generation);
            NetworkDiagnostics stats=new NetworkDiagnostics();
            for(int ch=0;ch<4;ch++){
                // UDP reuses its owned wire question, TCP validates at the normal boundary.
                // A proof from another array must fall back to normal validation.
                byte[] reply=ch==0?DnsPolicy.resolveCurrent(q,()->view,r,stats,ch,()->0L,Dns.question(q)):
                        ch==1?DnsPolicy.resolveCurrent(q,()->view,r,stats,ch,()->0L,Dns.question(query("bad.example",1,42))):
                        DnsPolicy.resolveCurrent(q,()->view,r,stats,ch,()->0L);
                ok(code(reply)==codes[i]);ok(Dns.validResponse(q,reply));
            }
            ok(calls.get()==1);
            ok(stats.advertisingBlocked()==(i==0?4:0));
            ok(stats.blocked()==(codes[i]==3?4:0));
        }
        // Case folding is identical for compressed and explicit owners and targets.
        byte[] mixed=aliases(q,new String[][]{{"NEWS.Example","ADS.Example"},{"Ads.EXAMPLE","BAD.Example"}});
        ok(Dns.validResponse(q,mixed));
        ok(Dns.reachableAliases(mixed,Dns.question(q)).equals(List.of("ads.example","bad.example")));
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(mixed,Dns.question(q)),view)==FilterIndex.Decision.SECURITY);
        byte[] mixedCompressed=aliases(q,new String[][]{{"news.example","ADS.Example"}});
        ok(Dns.reachableAliases(mixedCompressed,Dns.question(q)).equals(List.of("ads.example")));
        // A/AAAA/HTTPS/CNAME queries share the same reachable CNAME policy.
        for(int type:new int[]{28,65,5}){
            byte[] typed=query("news.example",type,43);byte[] raw=aliases(typed,cases[0]);
            Resolver typedResolver=new Resolver(x->raw.clone(),()->0L,()->generation);
            NetworkDiagnostics typedStats=new NetworkDiagnostics();
            for(int ch=0;ch<4;ch++)ok(code(DnsPolicy.resolveCurrent(typed,()->view,typedResolver,typedStats,ch,()->0L))==3);
            ok(typedStats.advertisingBlocked()==4);
        }
        // Upstream NXDOMAIN is not attributed to the local advertising counter.
        byte[] upstreamNegative=aliases(q,cases[0]);upstreamNegative[3]=(byte)((upstreamNegative[3]&0xf0)|3);
        NetworkDiagnostics negativeStats=new NetworkDiagnostics();
        Resolver negative=new Resolver(x->upstreamNegative.clone(),()->0L,()->generation);
        ok(code(DnsPolicy.resolveCurrent(q,()->view,negative,negativeStats,0,()->0L))==3);
        ok(negativeStats.advertisingBlocked()==0&&negativeStats.blocked()==0);
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(aliases(q,cases[2]),Dns.question(q)),view)==FilterIndex.Decision.SECURITY);
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(aliases(q,cases[0]),Dns.question(q)),view)==FilterIndex.Decision.ADVERTISING);
        for(String[][] invalid:new String[][][]{{{"news.example","news.example"}},{{"news.example","ads.example"},{"news.example","bad.example"}}}){
            byte[] raw=aliases(q,invalid);Resolver r=new Resolver(x->raw.clone(),()->0L,()->generation);
            try{DnsPolicy.resolveCurrent(q,()->view,r,new NetworkDiagnostics(),0,()->0L);throw new AssertionError("invalid alias accepted");}catch(IOException expected){ok(true);}
        }
        // A compressed target can point to an earlier RR owner, including reverse answer order.
        byte[] compressed=aliases(q,new String[][]{{"bad.example","safe.example"},{"news.example","bad.example"}});
        int target=compressed.length-13; // wire length of bad.example = 13
        int owner=Dns.question(q).end;
        byte[] compact=Arrays.copyOf(compressed,target+2);
        Dns.put(compact,target-2,2);Dns.put(compact,target,0xc000|owner);
        ok(Dns.validResponse(q,compact));
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(compact,Dns.question(q)),view)==FilterIndex.Decision.SECURITY);
        // An unrelated additional CNAME must not be used to block the question.
        byte[] additional=aliases(q,cases[0]);Dns.put(additional,6,0);Dns.put(additional,10,1);
        ok(Dns.validResponse(q,additional));ok(DnsPolicy.aliasDecision(Dns.reachableAliases(additional,Dns.question(q)),view)==FilterIndex.Decision.ALLOW);
        // Real two-layer index: source exception is not inherited by a target.
        FilterIndex ads=new FilterIndex(Set.of("example"),Set.of("news.example","safe.example"));
        FilterIndex both=FilterIndex.withSecurity(ads,Set.of("bad.example"),Set.of());
        DnsPolicy.RuleView real=new DnsPolicy.RuleView(){public Object generation(){return generation;}
            public FilterIndex.Decision decision(String name){return both.decision(name);}};
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(aliases(q,cases[0]),Dns.question(q)),real)==FilterIndex.Decision.ADVERTISING);
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(aliases(q,cases[2]),Dns.question(q)),real)==FilterIndex.Decision.SECURITY);
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(aliases(q,cases[4]),Dns.question(q)),real)==FilterIndex.Decision.ALLOW);
        FilterIndex securityExcepted=FilterIndex.withSecurity(ads,Set.of("bad.example"),Set.of("bad.example"));
        DnsPolicy.RuleView exceptionView=new DnsPolicy.RuleView(){public Object generation(){return generation;}
            public FilterIndex.Decision decision(String name){return securityExcepted.decision(name);}};
        ok(DnsPolicy.aliasDecision(Dns.reachableAliases(aliases(q,cases[2]),Dns.question(q)),exceptionView)==FilterIndex.Decision.ADVERTISING);
        // Bound both record count and path length, independent of input order.
        for(int count:new int[]{32,33,65}){
            String[][] chain=new String[count][2];String from="news.example";
            for(int j=0;j<count;j++){String to="n"+j+".example";chain[j]=new String[]{from,to};from=to;}
            byte[] chainReply=aliases(q,chain);ok(Dns.validResponse(q,chainReply));
            try{List<String> names=Dns.reachableAliases(chainReply,Dns.question(q));ok(count==32&&names.size()==32);}
            catch(IOException expected){ok(count>32);}
        }
        // Generation switch while walking the alias: retry, never return the stale decision.
        AtomicReference<DnsPolicy.RuleView> live=new AtomicReference<>();
        DnsPolicy.RuleView changed=new DnsPolicy.RuleView(){final Object token=new Object();public Object generation(){return token;}public FilterIndex.Decision decision(String n){return FilterIndex.Decision.ALLOW;}};
        DnsPolicy.RuleView before=new DnsPolicy.RuleView(){public Object generation(){return generation;}public FilterIndex.Decision decision(String n){if(n.equals("ads.example")){live.set(changed);return FilterIndex.Decision.ADVERTISING;}return FilterIndex.Decision.ALLOW;}};
        live.set(before);byte[] raw=aliases(q,cases[0]);
        Resolver raced=new Resolver(x->raw.clone(),()->0L,()->live.get().generation());NetworkDiagnostics raceStats=new NetworkDiagnostics();
        try{DnsPolicy.resolveCurrent(q,live::get,raced,raceStats,0,()->0L);throw new AssertionError("obsolete alias decision");}catch(Resolver.RulesChangedException expected){ok(true);}
        ok(raceStats.advertisingBlocked()==0);ok(raceStats.blocked()==0);
        ok(code(DnsPolicy.resolveCurrent(q,live::get,raced,raceStats,0,()->0L))==0);
        byte[] broken=aliases(q,cases[0]);broken[broken.length-1]=1;
        AtomicInteger retries=new AtomicInteger();
        byte[] healthy=aliases(q,cases[4]);
        Resolver r=new Resolver(x->(retries.getAndIncrement()==0?broken:healthy).clone(),()->0L,()->generation);
        NetworkDiagnostics recoveryStats=new NetworkDiagnostics();r.diagnostics(recoveryStats);
        try{DnsPolicy.resolveCurrent(q,()->view,r,recoveryStats,0,()->0L);throw new AssertionError("invalid target accepted");}catch(IOException expected){ok(true);}
        ok(recoveryStats.snapshot().cacheEntries==0);
        ok(code(DnsPolicy.resolveCurrent(q,()->view,r,recoveryStats,0,()->0L))==0);
        ok(retries.get()==2&&recoveryStats.snapshot().cacheEntries==1);
        // Fixed-seed malformed wire inputs: parser must either produce a bounded
        // path or reject the response, never escape with an unchecked exception.
        byte[] fixture=aliases(q,cases[2]);Random random=new Random(2142);int envelopes=0,rejected=0;
        for(int i=0;i<10000;i++){
            byte[] mutated=fixture.clone();int changes=1+random.nextInt(4);
            for(int j=0;j<changes;j++)mutated[random.nextInt(mutated.length)]=(byte)random.nextInt(256);
            if(!Dns.validResponse(q,mutated))continue;
            envelopes++;
            try{if(Dns.reachableAliases(mutated,Dns.question(q)).size()>32)throw new AssertionError("unbounded alias path");}
            catch(IOException expected){rejected++;}
        }
        ok(envelopes>0&&rejected>0);
        System.out.println("CNAME robustness: 10000 deterministic mutations, "+envelopes+" valid envelopes, "+rejected+" rejected alias paths; no unchecked exceptions");
    }
    public static void main(String[] args)throws Exception {
        aliasTests();
        // A syntactically valid provider refusal is distinct from transport failure.
        Object token=new Object();
        DnsPolicy.RuleView allow=new DnsPolicy.RuleView(){
            public Object generation(){return token;}
            public FilterIndex.Decision decision(String name){return FilterIndex.Decision.ALLOW;}
        };
        byte[] probe=query("example.test",1,17);
        NetworkDiagnostics causes=new NetworkDiagnostics();
        for(int rc:new int[]{2,5,0}){
            Resolver candidate=new Resolver(x->Dns.error(x,Dns.question(x),rc),()->0L,()->token);
            ok(code(DnsPolicy.resolveCurrent(probe,()->allow,candidate,causes,0,()->0L))==rc);
        }
        Resolver broken=new Resolver(x->{throw new IOException("test");},()->0L,()->token);
        try{DnsPolicy.resolveCurrent(probe,()->allow,broken,causes,0,()->0L);throw new AssertionError("transport accepted");}catch(IOException expected){ok(true);}
        try{DnsPolicy.resolveCurrent(new byte[0],()->allow,broken,causes,0,()->0L);throw new AssertionError("invalid query accepted");}catch(IOException expected){ok(true);}
        // An unrelated proof must never turn malformed bytes into a valid question.
        try{DnsPolicy.resolveCurrent(new byte[0],()->allow,broken,new NetworkDiagnostics(),0,()->0L,Dns.question(probe));throw new AssertionError("wrong proof accepted");}catch(IOException expected){ok(true);}
        NetworkDiagnostics.Snapshot failureSnapshot=causes.snapshot();
        for(NetworkDiagnostics.DnsFailure reason:NetworkDiagnostics.DnsFailure.values()){
            boolean counted=reason==NetworkDiagnostics.DnsFailure.SERVFAIL||reason==NetworkDiagnostics.DnsFailure.REFUSED||reason==NetworkDiagnostics.DnsFailure.RESOLUTION||reason==NetworkDiagnostics.DnsFailure.INVALID_QUERY;
            ok(failureSnapshot.dnsFailures[reason.ordinal()]==(counted?1:0));
        }
        ok(failureSnapshot.failed()==4);
        ok(!failureSnapshot.details().contains("example.test"));
        RuleParser.Parsed p=RuleParser.parseBoth(Files.newInputStream(Paths.get("app/src/main/assets/domains.txt")));
        AtomicReference<FilterIndex> rules=new AtomicReference<>(new FilterIndex(p.deny,p.allow));
        AtomicInteger calls=new AtomicInteger();AtomicLong clock=new AtomicLong();
        Resolver resolver=new Resolver(q->{calls.incrementAndGet();clock.addAndGet(5);return answer(q);},clock::get);
        NetworkDiagnostics stats=new NetworkDiagnostics();
        String[] controls={"example.com","example.org","wikipedia.org","www.wikipedia.org","service-public.fr","github.com","mozilla.org","www.mozilla.org","openstreetmap.org","www.openstreetmap.org"};
        for(int ch=0;ch<4;ch++){
            int before=calls.get();
            for(String domain:p.deny)for(String name:new String[]{domain,"sub."+domain})for(int type:new int[]{1,28,65}){
                byte[] q=query(name,type,42);byte[] r=DnsPolicy.resolve(q,n->rules.get().blocked(n),resolver,stats,ch,clock::get);
                ok(code(r)==3);ok(Dns.validResponse(q,r));
            }
            ok(calls.get()==before);
            for(String name:controls)for(int type:new int[]{1,28,65}){
                byte[] q=query(name,type,13);byte[] r=DnsPolicy.resolve(q,n->rules.get().blocked(n),resolver,stats,ch,clock::get);
                ok(code(r)==0);ok(Dns.validResponse(q,r));
            }
            ok(calls.get()==before+controls.length*3);
            long[] row=stats.snapshot().rows[ch];ok(row[0]==p.deny.size()*6+controls.length*3);ok(row[1]==p.deny.size()*6);ok(row[2]==0);
        }
        // Explicit exception and cache hit after policy changes.
        byte[] q=query("doubleclick.net",1,7);rules.set(new FilterIndex(p.deny,Set.of("doubleclick.net")));
        ok(code(DnsPolicy.resolve(q,n->rules.get().blocked(n),resolver,stats,0,clock::get))==0);
        Resolver cached=new Resolver(x->NetworkTest.answer(x,30),clock::get);
        byte[] a=query("example.com",1,5);DnsPolicy.resolve(a,n->rules.get().blocked(n),cached,stats,0,clock::get);
        rules.set(new FilterIndex(Set.of("example.com"),Set.of()));
        ok(code(DnsPolicy.resolve(a,n->rules.get().blocked(n),cached,stats,2,clock::get))==3);
        // New list installed while a resolution is in flight, both transport paths.
        for(int ch=0;ch<4;ch++){
            rules.set(new FilterIndex(Set.of(),Set.of()));
            final int channel=ch;
            CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
            Resolver delayed=new Resolver(x->{entered.countDown();try{if(!release.await(3,TimeUnit.SECONDS))throw new IOException("timeout");}catch(InterruptedException e){throw new InterruptedIOException();}return answer(x);},clock::get);
            ExecutorService pool=Executors.newSingleThreadExecutor();try{
                Future<byte[]> f=pool.submit(()->DnsPolicy.resolve(a,n->rules.get().blocked(n),delayed,stats,channel,clock::get));
                ok(entered.await(3,TimeUnit.SECONDS));rules.set(new FilterIndex(Set.of("example.com"),Set.of()));release.countDown();ok(code(f.get(3,TimeUnit.SECONDS))==3);
            }finally{release.countDown();pool.shutdownNow();}
        }
        rules.set(new FilterIndex(Set.of(),Set.of()));
        try{DnsPolicy.resolve(new byte[0],n->false,resolver,stats,0,clock::get);throw new AssertionError("invalid query");}catch(IOException expected){ok(true);}
        Resolver failure=new Resolver(x->Dns.error(x,Dns.question(x),2),clock::get);
        ok(code(DnsPolicy.resolve(a,n->false,failure,stats,0,clock::get))==2);ok(stats.snapshot().rows[0][2]==2);
        System.out.println("Shared DNS policy: "+checks+" assertions OK; "+p.deny.size()+" bundled domains; "+controls.length+" offline controls; four channels");
    }
}
