package fr.bloquepub.app;

import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Host-only synthetic scoped-feed benchmark, not an Android PSS measurement. */
public final class ScopedFeedPerf {
    private static volatile Object retained;
    public static void main(String[] args)throws Exception{
        int n=Integer.parseInt(args[0]);
        if(n<1||n>ScopedAdvertisingFeed.MAX_RULES)throw new IllegalArgumentException("rule count");
        StringBuilder text=new StringBuilder("pepouz:ads:scope:v1\n");
        for(int i=0;i<n;i++)text.append("e:ads").append(i).append(".bench.example\n");
        byte[] body=text.toString().getBytes(StandardCharsets.US_ASCII);
        com.sun.management.ThreadMXBean mx=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();
        if(!mx.isThreadAllocatedMemorySupported())throw new UnsupportedOperationException("allocation counter unavailable");
        if(!mx.isThreadAllocatedMemoryEnabled())mx.setThreadAllocatedMemoryEnabled(true);
        long id=Thread.currentThread().getId();
        for(int i=0;i<15;i++)retained=ScopedAdvertisingFeed.signed(body);
        long[] time=new long[21],alloc=new long[21];
        for(int i=0;i<time.length;i++){
            long startBytes=mx.getThreadAllocatedBytes(id),start=System.nanoTime();
            ScopedAdvertisingFeed.Parsed result=ScopedAdvertisingFeed.signed(body);
            time[i]=System.nanoTime()-start;alloc[i]=mx.getThreadAllocatedBytes(id)-startBytes;
            if(result.exact.size()!=n||!result.suffix.isEmpty())throw new AssertionError("incorrect scope/count");
            retained=result;
        }
        Arrays.sort(time);Arrays.sort(alloc);
        System.out.printf(java.util.Locale.ROOT,"rules=%d bytes=%d median_ms=%.3f alloc_bytes=%d%n",
                n,body.length,time[10]/1e6,alloc[10]);
    }
}
