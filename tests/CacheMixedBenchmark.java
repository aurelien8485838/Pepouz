package fr.pepouz.app;
import java.lang.management.ManagementFactory;
import java.util.*;
import java.util.concurrent.*;

/** Synthetic shared cache: 60% hits, 25% absent, 15% EDNS bypass. No network. */
public final class CacheMixedBenchmark {
    static volatile long sink;
    static final int OPS=200000;
    public static void main(String[] args)throws Exception {
        int workers=Integer.parseInt(args[0]); boolean telemetry=Boolean.parseBoolean(args[1]);
        DnsCache cache=new DnsCache(256,512*1024,()->0L);
        NetworkDiagnostics d=telemetry?new NetworkDiagnostics():null;
        byte[][] hit=new byte[128][], miss=new byte[128][], edns=new byte[128][];
        for(int i=0;i<128;i++){hit[i]=CacheMixedTest.query(i);miss[i]=CacheMixedTest.query(i+128);edns[i]=CacheMixedTest.edns(hit[i]);cache.put(hit[i],NetworkTest.answer(hit[i],30));}
        var bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();bean.setThreadAllocatedMemoryEnabled(true);
        ExecutorService pool=Executors.newFixedThreadPool(workers);
        long[] times=new long[5], alloc=new long[5];
        try {for(int run=-3;run<5;run++){
            CountDownLatch ready=new CountDownLatch(workers), start=new CountDownLatch(1);
            List<Future<long[]>> fs=new ArrayList<>();
            for(int w=0;w<workers;w++){final int seed=w;fs.add(pool.submit(()->{
                Random random=new Random(seed);ready.countDown();start.await();long id=Thread.currentThread().getId(), a=bean.getThreadAllocatedBytes(id),sum=0;
                for(int i=0;i<OPS;i++){int j=random.nextInt(128), kind=i%20;byte[] r=cache.get(kind<12?hit[j]:kind<17?miss[j]:edns[j],d);if(r!=null)sum+=r[r.length-1];}
                return new long[]{bean.getThreadAllocatedBytes(id)-a,sum};}));}
            ready.await();long t=System.nanoTime();start.countDown();long bytes=0,sum=0;
            for(var f:fs){long[] r=f.get();bytes+=r[0];sum+=r[1];}long dt=System.nanoTime()-t;
            if(sum!=workers*OPS*12L/20*4)throw new AssertionError("hit count");sink=sum;
            if(run>=0){times[run]=dt;alloc[run]=bytes;}
        }}finally{pool.shutdownNow();}
        Arrays.sort(times);Arrays.sort(alloc);
        System.out.printf(Locale.ROOT,"workers=%d telemetry=%s median wall ns/op=%.2f bytes/op=%.2f%n",workers,telemetry,times[2]/(double)(workers*OPS),alloc[2]/(double)(workers*OPS));
    }
}
