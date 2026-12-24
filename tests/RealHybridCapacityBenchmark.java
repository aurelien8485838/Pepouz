package fr.pepouz.app;
import java.nio.file.*;
import java.util.*;
/** Host-only test: raw corpus inputs, simultaneous indexes, replacement while old index retained. */
public final class RealHybridCapacityBenchmark {
    static volatile FilterIndex oldIndex, newIndex;
    static long heap() throws InterruptedException {
        System.gc(); Thread.sleep(150); System.gc(); Thread.sleep(150);
        Runtime r=Runtime.getRuntime(); return r.totalMemory()-r.freeMemory();
    }
    static FilterIndex build(Path ads, Path cyber) throws Exception {
        Set<String> a=SecurityDomainFeed.read(Files.newInputStream(ads));
        Set<String> c=SecurityDomainFeed.read(Files.newInputStream(cyber));
        FilterIndex index=SecurityDomainFeed.candidate(a,Set.of(),c);
        for(String d:c) if(index.decision(d)!=FilterIndex.Decision.SECURITY || index.decision("x."+d)!=FilterIndex.Decision.SECURITY) throw new AssertionError("cyber coverage");
        FilterIndex adsOnly=index.withoutSecurity();
        for(String d:a) if(adsOnly.decision(d)!=FilterIndex.Decision.ADVERTISING||adsOnly.decision("x."+d)!=FilterIndex.Decision.ADVERTISING) throw new AssertionError("ad coverage");
        if(index.blocked("pepouz-benchmark.invalid")) throw new AssertionError("negative control");
        System.out.printf("ads=%d cyber=%d decisions=%d packed_bytes=%d%n",a.size(),c.size(),2*(a.size()+c.size())+1,index.payloadBytes());
        return index;
    }
    public static void main(String[] args) throws Exception {
        Path ads=Path.of(args[0]), cyber=Path.of(args[1]);
        long baseline=heap(), start=System.nanoTime();
        oldIndex=build(ads,cyber);
        System.out.printf("retained_delta_bytes=%d build_and_check_ms=%d%n",heap()-baseline,(System.nanoTime()-start)/1000000);
        newIndex=build(ads,cyber);
        System.out.printf("two_indexes_delta_bytes=%d%n",heap()-baseline);
        oldIndex=null;
        System.out.printf("after_release_delta_bytes=%d%n",heap()-baseline);
    }
}
