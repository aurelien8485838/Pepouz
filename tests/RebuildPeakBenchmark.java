package fr.pepouz.app;
import java.io.*;
import java.lang.management.*;
import java.nio.file.*;
import java.util.*;
/** Host-only measurement: two full indexes, no Android/PSS claim. */
public final class RebuildPeakBenchmark {
    static volatile FilterIndex active;
    static FilterIndex build(Path input,Path builtIn)throws IOException {
        return RuleParser.downloaded(Files.newInputStream(input)).mergeForIndex(RuleParser.parseBoth(Files.newInputStream(builtIn)),"safe.doubleclick.net");
    }
    static long used(){return ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();}
    public static void main(String[] args)throws Exception {
        Path input=Path.of(args[0]), builtIn=Path.of(args[1]);
        active=build(input,builtIn);
        FilterIndex previous=active;
        boolean oldDecision=previous.blocked("doubleclick.net");
        System.gc(); long before=used();
        List<MemoryPoolMXBean> pools=ManagementFactory.getMemoryPoolMXBeans();
        for(MemoryPoolMXBean p:pools)if(p.getType()==MemoryType.HEAP)p.resetPeakUsage();
        com.sun.management.ThreadMXBean bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();
        long id=Thread.currentThread().getId(), allocated=bean.getThreadAllocatedBytes(id), start=System.nanoTime();
        FilterIndex next=build(input,builtIn);
        long elapsed=System.nanoTime()-start, bytes=bean.getThreadAllocatedBytes(id)-allocated;
        long poolPeaks=0;for(MemoryPoolMXBean p:pools)if(p.getType()==MemoryType.HEAP)poolPeaks+=p.getPeakUsage().getUsed();
        if(active!=previous||previous.denyCount()!=next.denyCount()||previous.allowCount()!=next.allowCount()||previous.payloadBytes()!=next.payloadBytes())throw new AssertionError("coexistence");
        System.gc();long both=used();
        if(previous.blocked("doubleclick.net")!=oldDecision||next.blocked("doubleclick.net")!=oldDecision||next.blocked("safe.doubleclick.net"))throw new AssertionError("decisions");
        active=next;previous=null;System.gc();long after=used();
        System.out.printf(Locale.ROOT,"deny=%d allow=%d payload=%d old_live=%d both_live=%d new_live=%d pool_peak_sum=%d alloc=%d ms=%.2f%n",next.denyCount(),next.allowCount(),next.payloadBytes(),before,both,after,poolPeaks,bytes,elapsed/1e6);
    }
}
