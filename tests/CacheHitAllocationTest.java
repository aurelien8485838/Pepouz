package fr.bloquepub.app;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;

/** Exact-wire hits must preserve eligibility, ownership, TTL and telemetry. */
public final class CacheHitAllocationTest {
    public static void main(String[] args) {
        AtomicLong clock=new AtomicLong();
        DnsCache cache=new DnsCache(256,512*1024,clock::get);
        byte[] q=NetworkTest.query(), answer=NetworkTest.answer(q,30);
        cache.put(q,answer);
        byte[] original=q.clone(); q[13]='z'; answer[answer.length-1]=99;
        Random random=new Random(196); int checks=0;
        for(int i=0;i<20000;i++) {
            byte[] candidate=Arrays.copyOf(original,i%5==0?random.nextInt(300):original.length);
            if(candidate.length>=2){candidate[0]=(byte)random.nextInt();candidate[1]=(byte)random.nextInt();}
            if(i%3!=0&&candidate.length>2)candidate[2+random.nextInt(candidate.length-2)]=(byte)random.nextInt();
            boolean exact=candidate.length==original.length&&Arrays.equals(Arrays.copyOfRange(candidate,2,candidate.length),Arrays.copyOfRange(original,2,original.length));
            NetworkDiagnostics d=new NetworkDiagnostics(); byte[] hit=cache.get(candidate,d);
            if((hit!=null)!=exact)throw new AssertionError("hit "+i);
            byte[] withoutDiagnostics=cache.get(candidate);
            if(!Arrays.equals(hit,withoutDiagnostics))throw new AssertionError("diagnostic parity "+i);
            int reason=exact?0:DnsCache.eligibleQuestion(candidate)==null?3:1;
            if(d.snapshot().cacheReasons[reason]!=1)throw new AssertionError("reason "+i);
            if(hit!=null){if(hit[0]!=candidate[0]||hit[1]!=candidate[1]||hit[hit.length-1]!=4)throw new AssertionError("ownership");hit[hit.length-1]=0;}
            checks++;
        }
        // Exercise the non-materializing miss validator against the full parser.
        for(int i=0;i<20000;i++) {
            byte[] candidate=Arrays.copyOf(original,i%4==0?random.nextInt(300):original.length);
            if(candidate.length>13)candidate[13]='z'; // never the stored key
            if(candidate.length>0&&i%3!=0)candidate[random.nextInt(candidate.length)]=(byte)random.nextInt(256);
            if(candidate.length==original.length&&Arrays.equals(Arrays.copyOfRange(candidate,2,candidate.length),Arrays.copyOfRange(original,2,original.length)))continue;
            NetworkDiagnostics d=new NetworkDiagnostics();
            if(cache.get(candidate,d)!=null)throw new AssertionError("unexpected hit");
            int reason=DnsCache.eligibleQuestion(candidate)==null?3:1;
            if(d.snapshot().cacheReasons[reason]!=1)throw new AssertionError("miss validation parity "+i);
            checks++;
        }
        // Largest legal uncompressed name: 63+63+63+61 plus three dots.
        byte[] max=new byte[271];System.arraycopy(original,0,max,0,12);int p=12;
        for(int n:new int[]{63,63,63,61}){max[p++]=(byte)n;Arrays.fill(max,p,p+n,(byte)'a');p+=n;}
        max[p++]=0;Dns.put(max,p,1);Dns.put(max,p+2,1);
        cache.put(max,NetworkTest.answer(max,30));if(cache.get(max)==null)throw new AssertionError("max question");checks++;
        // The reusable probe must not retain caller-owned wire bytes after any path.
        try {
            var f=DnsCache.class.getDeclaredField("lookup");f.setAccessible(true);
            Object key=f.get(cache);var data=key.getClass().getDeclaredField("data");data.setAccessible(true);
            cache.get(original);if(data.get(key)!=null)throw new AssertionError("retained hit query");
            cache.get(CacheMixedTest.query(999));if(data.get(key)!=null)throw new AssertionError("retained miss query");
            cache.discard(original);if(data.get(key)!=null||cache.get(original)!=null)throw new AssertionError("discard probe");
            cache.put(original,NetworkTest.answer(original,30));
            cache.put(original,NetworkTest.answer(original,30));
            if(data.get(key)!=null||cache.get(original)==null)throw new AssertionError("replacement probe");
            checks+=4;
        }catch(ReflectiveOperationException e){throw new AssertionError(e);}
        clock.set(1);if(DnsCache.u32(cache.get(original),original.length+6)!=29)throw new AssertionError("TTL");checks++;
        clock.set(30000);if(cache.get(original)!=null)throw new AssertionError("expiry");checks++;
        System.out.println("Cache exact-hit differential: "+checks+" assertions OK");
    }
}
