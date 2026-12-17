package fr.bloquepub.app;
import java.io.IOException;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicInteger;

public final class CacheTelemetryTest {
    private static int checks;
    private static void ok(boolean v){if(!v)throw new AssertionError("Cache telemetry "+(checks+1));checks++;}
    private static boolean oldEligible(byte[] q){Dns.Question a=Dns.question(q);return a!=null&&a.end==q.length&&Dns.u16(q,6)==0&&Dns.u16(q,8)==0&&Dns.u16(q,10)==0&&Dns.u16(q,a.end-2)==1&&q[3]==0&&(q[2]&255)<=1;}
    public static void main(String[] args)throws Exception{
        byte[] q=NetworkTest.query();Random rnd=new Random(154);
        ok(DnsCache.eligibleQuestion(null)==null);
        for(int i=0;i<10000;i++){
            byte[] v=Arrays.copyOf(q,i%4==0?rnd.nextInt(q.length+12):q.length);
            if(v.length>0&&i%5!=0)v[rnd.nextInt(v.length)]=(byte)rnd.nextInt(256);
            ok(oldEligible(v)==(DnsCache.eligibleQuestion(v)!=null));
        }
        AtomicLong time=new AtomicLong();AtomicInteger calls=new AtomicInteger();
        NetworkDiagnostics d=new NetworkDiagnostics();
        Resolver r=new Resolver(x->{time.addAndGet(25);int n=calls.incrementAndGet();if(n==4)throw new IOException("simulated");if(n==5)return new byte[0];if(n==6)return Dns.error(x,Dns.question(x),2);return NetworkTest.answer(x,2);},time::get);
        r.diagnostics(d);r.resolve(q);ok(calls.get()==1);NetworkDiagnostics.Snapshot s=d.snapshot();ok(s.cacheMisses==1&&s.cacheReasons[1]==1&&s.cacheEntries==1&&s.cacheBytes>0);
        byte[] q2=q.clone();q2[0]=42;ok(r.resolve(q2)[0]==42);ok(calls.get()==1);s=d.snapshot();ok(s.cacheHits==1&&s.cacheReasons[0]==1);
        time.addAndGet(2000);r.resolve(q);s=d.snapshot();ok(s.cacheReasons[2]==1&&s.cacheEntries==1);ok(calls.get()==2);
        byte[] edns=Arrays.copyOf(q,q.length+11);Dns.put(edns,10,1);Dns.put(edns,q.length+1,41);Dns.put(edns,q.length+3,1232);
        r.resolve(edns);s=d.snapshot();ok(s.cacheReasons[3]==1&&s.cacheMisses==3&&s.cacheEntries==1);ok(calls.get()==3);
        byte[] b=q.clone();b[13]='b';for(int i=0;i<2;i++){try{r.resolve(b);throw new AssertionError("failure expected");}catch(IOException e){ok(true);}}
        ok((r.resolve(b)[3]&15)==2);s=d.snapshot();ok(s.upstream[0]==6&&s.upstream[1]==2);ok(s.upstream[2]==150&&s.upstream[3]==25);ok(s.upstreamPercentile(50)==50&&s.upstreamPercentile(95)==50&&s.upstreamPercentile(99)==50);ok(s.cacheReasons[1]==4);ok(s.cacheEntries==1);
        s.cacheReasons[0]=999;s.upstream[0]=999;s.upstreamHistogram[0]=999;ok(d.snapshot().cacheReasons[0]==1&&d.snapshot().upstream[0]==6&&d.snapshot().upstreamHistogram[0]==0);
        r.networkChanged();s=d.snapshot();ok(s.cacheEntries==0&&s.cacheBytes==0);ok(s.cacheHits==1&&s.upstream[0]==6);
        ok(new NetworkDiagnostics().snapshot().upstreamPercentile(50)==-1);
        ok(s.details().contains("Cache BYPASS: 1")&&s.details().contains("Cache entrées/octets estimés: 0 / 0"));
        AtomicLong sweepClock=new AtomicLong();
        NetworkDiagnostics swept=new NetworkDiagnostics();
        Resolver sweeping=new Resolver(x->NetworkTest.answer(x,120),sweepClock::get);sweeping.diagnostics(swept);
        sweeping.resolve(q);
        sweepClock.set(60000);sweeping.resolve(b);ok(sweeping.healthTick());ok(swept.snapshot().cacheEntries==2);
        sweepClock.set(120000);ok(sweeping.healthTick());ok(swept.snapshot().cacheEntries==1);
        ok(swept.snapshot().cacheMisses==2&&swept.snapshot().cacheHits==0);
        sweeping.resolve(b);ok(swept.snapshot().cacheHits==1&&swept.snapshot().cacheEntries==1);
        sweepClock.set(180000);ok(sweeping.healthTick());ok(swept.snapshot().cacheEntries==0&&swept.snapshot().cacheBytes==0);
        System.out.println("Cache telemetry and eligibility: "+checks+" assertions OK");
    }
}
