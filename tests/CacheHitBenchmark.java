package fr.pepouz.app;
import java.lang.management.ManagementFactory;
import java.util.Arrays;
public final class CacheHitBenchmark {
    static volatile int sink;
    public static void main(String[] args) {
        byte[] q=NetworkTest.query();DnsCache cache=new DnsCache(256,512*1024,()->0L);cache.put(q,NetworkTest.answer(q,30));
        com.sun.management.ThreadMXBean bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();
        bean.setThreadAllocatedMemoryEnabled(true);long id=Thread.currentThread().getId();
        long[] times=new long[7], alloc=new long[7];
        for(int run=-4;run<7;run++){
            long a=bean.getThreadAllocatedBytes(id), t=System.nanoTime();int sum=0;
            for(int i=0;i<500000;i++){q[0]=(byte)i;byte[] hit=cache.get(q);sum+=hit[hit.length-1];}
            long dt=System.nanoTime()-t, da=bean.getThreadAllocatedBytes(id)-a;sink=sum;
            if(run>=0){times[run]=dt;alloc[run]=da;}
        }
        Arrays.sort(times);Arrays.sort(alloc);System.out.printf(java.util.Locale.ROOT,"median ns/op %.2f bytes/op %.2f%n",times[3]/500000.0,alloc[3]/500000.0);
    }
}
