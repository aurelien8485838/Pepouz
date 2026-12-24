package fr.pepouz.app;
import java.util.Set;
import java.util.Random;
public final class ExactAdvertisingIndexTest {
    private static void expect(FilterIndex i,String q,FilterIndex.Decision d){if(i.decision(q)!=d)throw new AssertionError(q+": "+i.decision(q)+" != "+d);}
    public static void main(String[] args)throws Exception{
        FilterIndex i=FilterIndex.withExactAdvertising(Set.of("suffix.test"),Set.of("safe.test"),Set.of("ads.test","child.ads.test","safe.test"));
        var ad=FilterIndex.Decision.ADVERTISING;var ok=FilterIndex.Decision.ALLOW;var sec=FilterIndex.Decision.SECURITY;
        expect(i,"ADS.TEST.",ad);expect(i,"child.ads.test",ad);expect(i,"other.ads.test",ok);expect(i,"x.child.ads.test",ok);expect(i,"safe.test",ok);expect(i,"x.suffix.test",ad);
        if(i.denyCount()!=3||!i.auditSample())throw new AssertionError("packed count");
        FilterIndex both=FilterIndex.withSecurity(i,Set.of("ads.test"),Set.of("child.ads.test"));
        expect(both,"ads.test",sec);expect(both,"child.ads.test",ad);expect(both,"other.ads.test",sec);
        expect(both.withoutSecurity(),"other.ads.test",ok);expect(both.withoutAdvertising(),"child.ads.test",ok);
        expect(both.replaceAdvertising(new FilterIndex(Set.of(),Set.of())),"child.ads.test",ok);
        expect(both.replaceAdvertising(i),"child.ads.test",ad);
        FilterIndex lengths=FilterIndex.withExactAdvertising(Set.of("a.test","longer.example.test"),Set.of(),Set.of("x.test","longest.example.test"));
        expect(lengths,"a.test",ad);expect(lengths,"very.long.a.test",ad);expect(lengths,"longer.example.test",ad);expect(lengths,"x.test",ad);expect(lengths,"a.x.test",ok);expect(lengths,"test",ok);expect(lengths,"longest.example.test",ad);expect(lengths,"x.longest.example.test",ok);
        Random r=new Random(21512);for(int n=0;n<10000;n++){String q="n"+r.nextInt(100000)+".ads.test";expect(i,q,ok);}
        Thread.currentThread().interrupt();try{FilterIndex.withExactAdvertising(Set.of(),Set.of(),Set.of("ads.test"));throw new AssertionError("cancellation");}catch(java.io.InterruptedIOException expected){}finally{Thread.interrupted();}
        System.out.println("Exact advertising: 10021 decisions and structural/cancellation checks passed");
    }
}
