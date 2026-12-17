package fr.bloquepub.app;
import java.io.*;
import java.net.SocketTimeoutException;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

/** No real network traffic or user query data. */
public final class DnsProfileTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("DNS profile #"+(checks+1));checks++;}
    interface Run {void go()throws IOException;}
    static void fail(Class<? extends IOException> type,Run run)throws IOException{
        try{run.go();throw new AssertionError("expected failure");}catch(IOException e){ok(type.isInstance(e));}
    }
    public static void main(String[] args)throws Exception{
        byte[] q=NetworkTest.query();AtomicLong time=new AtomicLong();
        for(Net.DnsProfile profile:Net.DnsProfile.values()){
            List<String> calls=new ArrayList<>();Net.Budget budget=new Net.Budget(12000,time::get);
            byte[] good=NetworkTest.answer(q,10);
            byte[] result=Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);ok(b!=budget);ok(b.timeout(12000)<=4000);ok(query==q);return good;});
            ok(result==good);ok(calls.size()==1);String primary=calls.get(0);calls.clear();
            result=Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);if(calls.size()==1)throw new SocketTimeoutException();return good;});
            ok(result==good);ok(calls.size()==2);ok(calls.get(0).equals(primary));String secondary=calls.get(1);ok(!primary.equals(secondary));
            if(profile==Net.DnsProfile.STANDARD){ok(primary.equals("https://cloudflare-dns.com/dns-query"));ok(secondary.equals("https://dns.google/dns-query"));}
            else if(profile==Net.DnsProfile.PROTECTIVE_CANDIDATE){ok(primary.equals("https://security.cloudflare-dns.com/dns-query"));ok(secondary.equals("https://doh.cleanbrowsing.org/doh/security-filter/"));}
            else if(profile==Net.DnsProfile.PROTECTIVE_QUAD9_CANDIDATE){ok(primary.equals("https://security.cloudflare-dns.com/dns-query"));ok(secondary.equals("tls://dns.quad9.net:853"));}
            else if(profile==Net.DnsProfile.PROTECTIVE_CONTROLD_CANDIDATE){ok(primary.equals("https://security.cloudflare-dns.com/dns-query"));ok(secondary.equals("https://freedns.controld.com/p1"));}
            else throw new AssertionError("Unexpected DNS profile");
            for(int code:new int[]{0,2,3,5}){
                calls.clear();byte[] negative=Dns.error(q,Dns.question(q),code);
                result=Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);return negative;});
                ok(result==negative);ok(calls.size()==(profile==Net.DnsProfile.STANDARD&&(code==2||code==5)?2:1));
            }
            // A valid sinkhole answer is not retried or classified as a local block.
            byte[] sink=good.clone();Arrays.fill(sink,sink.length-4,sink.length,(byte)0);
            calls.clear();result=Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);return sink;});ok(result==sink);ok(calls.size()==1);
            // Standard route preserves a DNS error when the second transport fails.
            // Candidate returns it immediately rather than bypassing a possible policy refusal.
            byte[] refusal=Dns.error(q,Dns.question(q),5);calls.clear();
            result=Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);if(calls.size()==1)return refusal;throw new IOException();});
            ok(result==refusal);ok(calls.size()==(profile==Net.DnsProfile.STANDARD?2:1));
            calls.clear();byte[] wrong=good.clone();wrong[0]^=1;
            result=Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);return calls.size()==1?wrong:good;});ok(result==good);ok(calls.size()==2);
            calls.clear();fail(IOException.class,()->Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);throw new IOException();}));ok(calls.equals(Arrays.asList(primary,secondary)));
            calls.clear();fail(InterruptedIOException.class,()->Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);throw new InterruptedIOException();}));ok(calls.size()==1);
            calls.clear();try{fail(InterruptedIOException.class,()->Net.resolveProfile(q,profile,budget,(url,query,b)->{calls.add(url);Thread.currentThread().interrupt();return good;}));ok(calls.size()==1);}finally{Thread.interrupted();}
            calls.clear();fail(IOException.class,()->Net.resolveProfile(new byte[0],profile,budget,(url,query,b)->{calls.add(url);return good;}));ok(calls.isEmpty());
            calls.clear();AtomicLong deadline=new AtomicLong();Net.Budget shortBudget=new Net.Budget(1,deadline::get);
            fail(SocketTimeoutException.class,()->Net.resolveProfile(q,profile,shortBudget,(url,query,b)->{calls.add(url);deadline.set(2_000_000L);return good;}));ok(calls.size()==1);
            calls.clear();deadline.set(0);Net.Budget errorBudget=new Net.Budget(1,deadline::get);
            fail(SocketTimeoutException.class,()->Net.resolveProfile(q,profile,errorBudget,(url,query,b)->{calls.add(url);deadline.set(2_000_000L);throw new IOException();}));ok(calls.size()==1);
        }
        // A primary that consumes its slice cannot exhaust the whole route budget.
        AtomicLong slices=new AtomicLong();
        Net.Budget routeBudget=new Net.Budget(8000,slices::get);
        List<String> sliceCalls=new ArrayList<>();
        byte[] sliceAnswer=NetworkTest.answer(q,10);
        ok(Net.resolveProfile(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,routeBudget,(url,query,attempt)->{
            sliceCalls.add(url);ok(attempt.timeout(12000)==4000);
            if(sliceCalls.size()==1){slices.set(4_000_000_000L);attempt.check();throw new AssertionError("expired slice accepted");}
            slices.addAndGet(100_000_000L);return sliceAnswer;
        })==sliceAnswer);
        ok(sliceCalls.size()==2);
        slices.set(0);Net.Budget limited=new Net.Budget(5000,slices::get);
        sliceCalls.clear();
        ok(Net.resolveProfile(q,Net.DnsProfile.STANDARD,limited,(url,query,attempt)->{
            sliceCalls.add(url);
            if(sliceCalls.size()==1){ok(attempt.timeout(12000)==4000);slices.set(4_000_000_000L);throw new SocketTimeoutException();}
            ok(attempt.timeout(12000)==1000);return sliceAnswer;
        })==sliceAnswer);
        ok(sliceCalls.size()==2);
        // A completed protective refusal remains authoritative, even after its slice.
        slices.set(0);Net.Budget late=new Net.Budget(8000,slices::get);
        sliceCalls.clear();byte[] lateRefusal=Dns.error(q,Dns.question(q),5);
        ok(Net.resolveProfile(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,late,(url,query,attempt)->{
            sliceCalls.add(url);slices.set(4_100_000_000L);return lateRefusal;
        })==lateRefusal);
        ok(sliceCalls.size()==1);
        // Fixed public diagnostic: distinguish a real differential from a mere negative.
        Net.DnsExchange demo=(url,query,attempt)->{
            String name=Dns.question(query).name;
            byte[] positive=NetworkTest.answer(query,10);
            if(url.contains("security.cloudflare")&&name.equals("malware.testcategory.com")){
                Arrays.fill(positive,positive.length-4,positive.length,(byte)0);
                return positive;
            }
            if(url.contains("cleanbrowsing")&&name.equals("sub19.blocked-site-hole-cert.pl"))
                return Dns.error(query,Dns.question(query),3);
            return positive;
        };
        String evidence=Net.protectiveAudit(demo);
        ok(evidence.contains("Cloudflare Security : PASS"));
        ok(evidence.contains("CleanBrowsing Security : PASS"));
        evidence=Net.protectiveAudit((url,query,attempt)->Dns.error(query,Dns.question(query),3));
        ok(!evidence.contains(" : PASS"));
        evidence=Net.protectiveAudit((url,query,attempt)->NetworkTest.answer(query,10));
        ok(!evidence.contains(" : PASS"));
        evidence=Net.protectiveAudit((url,query,attempt)->{throw new IOException();});
        ok(!evidence.contains(" : PASS"));
        // Exercise the new factory, not only the underlying transport.
        List<String> protectedCalls=new ArrayList<>();
        Net.DnsExchange protectedExchange=(url,query,b)->{
            protectedCalls.add(url);
            if(protectedCalls.size()==1)throw new SocketTimeoutException();
            return NetworkTest.answer(query,10);
        };
        for(H4Admission.Outcome admission:H4Admission.Outcome.values()){
            if(admission!=H4Admission.Outcome.ELIGIBLE_FOR_REVIEW)
                fail(IOException.class,()->Net.protectiveUpstream(admission,protectedExchange));
        }
        fail(IOException.class,()->Net.protectiveUpstream(null,protectedExchange));
        ok(protectedCalls.isEmpty());
        H4Admission.Outcome admitted=H4Admission.evaluateV12(true,false,true,true,true,true);
        Resolver.Upstream protectedUpstream=Net.protectiveUpstream(admitted,protectedExchange);
        ok(Dns.validResponse(q,protectedUpstream.resolve(q),Dns.question(q)));
        ok(protectedCalls.equals(Arrays.asList("https://security.cloudflare-dns.com/dns-query","https://doh.cleanbrowsing.org/doh/security-filter/")));
        protectedCalls.clear();
        Resolver.Upstream unavailable=Net.protectiveUpstream(admitted,(url,query,b)->{
            protectedCalls.add(url);throw new IOException("offline");
        });
        fail(IOException.class,()->unavailable.resolve(q));
        ok(protectedCalls.equals(Arrays.asList("https://security.cloudflare-dns.com/dns-query","https://doh.cleanbrowsing.org/doh/security-filter/")));
        protectedCalls.clear();
        byte[] policyRefusal=Dns.error(q,Dns.question(q),5);
        Resolver.Upstream refusalRoute=Net.protectiveUpstream(admitted,(url,query,b)->{
            protectedCalls.add(url);return policyRefusal;
        });
        ok(refusalRoute.resolve(q)==policyRefusal);
        ok(protectedCalls.equals(Collections.singletonList("https://security.cloudflare-dns.com/dns-query")));
        // A future H4 integration must use separate fixed Resolver instances.
        AtomicLong profileClock=new AtomicLong();
        java.util.concurrent.atomic.AtomicInteger standardCalls=new java.util.concurrent.atomic.AtomicInteger(), protectiveCalls=new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean protectiveDown=new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicReference<Object> generation=new java.util.concurrent.atomic.AtomicReference<>(new Object());
        Resolver standard=new Resolver(x->{standardCalls.incrementAndGet();return NetworkTest.answer(x,300);},profileClock::get,generation::get);
        Resolver protective=new Resolver(x->{protectiveCalls.incrementAndGet();if(protectiveDown.get())throw new IOException();byte[] answer=NetworkTest.answer(x,300);Arrays.fill(answer,answer.length-4,answer.length,(byte)0);return answer;},profileClock::get,generation::get);
        byte[] standardAnswer=standard.resolve(q), protectiveAnswer=protective.resolve(q);
        ok(!Arrays.equals(standardAnswer,protectiveAnswer));
        ok(Arrays.equals(standardAnswer,standard.resolve(q)));ok(Arrays.equals(protectiveAnswer,protective.resolve(q)));
        ok(standardCalls.get()==1&&protectiveCalls.get()==1);
        protective.networkChanged();protectiveDown.set(true);
        for(int i=0;i<3;i++)fail(IOException.class,()->protective.resolve(q));
        fail(IOException.class,()->protective.resolve(q));ok(protectiveCalls.get()==4);
        ok(!protective.isHealthy()&&standard.isHealthy());
        ok(Arrays.equals(standardAnswer,standard.resolve(q)));ok(standardCalls.get()==1);
        protectiveDown.set(false);profileClock.set(5000);
        ok(Arrays.equals(protectiveAnswer,protective.resolve(q)));ok(protective.isHealthy());ok(protectiveCalls.get()==5);
        generation.set(new Object());standard.resolve(q);protective.resolve(q);
        ok(standardCalls.get()==2&&protectiveCalls.get()==6);
        standard.networkChanged();standard.resolve(q);protective.resolve(q);
        ok(standardCalls.get()==3&&protectiveCalls.get()==6);
        System.out.println("Profils DNS : "+checks+" assertions OK (secours cloisonnés, annulation et budget)");
    }
}
