package fr.pepouz.app;
import java.util.*;
/** Host-only mixed lookup microbenchmark, no network or Android performance claim. */
public final class IndexLookupBenchmark {
    public static void main(String[] args)throws Exception {
        Set<String> ads=new HashSet<>(),sec=new HashSet<>(),exact=new HashSet<>();
        for(int i=0;i<100000;i++)ads.add("tracker"+i+".example.net");
        for(int i=0;i<150000;i++)sec.add("malware"+i+".example.org");
        for(int i=0;i<6540;i++)exact.add("ad"+i+".example.com");
        FilterIndex index=FilterIndex.withSecurity(FilterIndex.withExactAdvertising(ads,Set.of("safe.tracker0.example.net"),exact),sec,Set.of("safe.malware0.example.org"));
        String[] q=new String[60000];
        for(int i=0;i<q.length;i++)q[i]=switch(i%6){case 0->"x.tracker"+i+".example.net";case 1->"malware"+i+".example.org";case 2->"ad"+(i%6540)+".example.com";case 3->"x.ad"+(i%6540)+".example.com";case 4->"www.site"+i+".fr";default->"safe.malware0.example.org";};
        Collections.shuffle(Arrays.asList(q),new Random(125));
        for(int round=0;round<8;round++){
            long t=System.nanoTime();int sum=0;
            for(int repeat=0;repeat<4;repeat++)for(String s:q)sum+=index.decision(s).ordinal();
            long ns=System.nanoTime()-t;
            if(sum!=160000)throw new AssertionError("checksum="+sum);
            if(round>=3)System.out.printf(Locale.ROOT,"ns_per_lookup=%.2f checksum=%d payload=%d%n",ns/240000.0,sum,index.payloadBytes());
        }
    }
}
