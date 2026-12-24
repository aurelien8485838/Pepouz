package fr.pepouz.app;
import java.lang.management.ManagementFactory;
import java.util.Arrays;
import java.util.Locale;
/** Host-only synthetic UDP response sizing, no network. */
public final class UdpFitBenchmark {
    private static volatile long sink;
    public static void main(String[] args){
        byte[] plain=NetworkTest.query(), edns=Arrays.copyOf(plain,plain.length+11);
        Dns.put(edns,10,1);Dns.put(edns,plain.length+1,41);Dns.put(edns,plain.length+3,1232);
        byte[][] queries={plain,edns};
        Dns.Question[] parsed={Dns.question(plain),Dns.question(edns)};
        byte[][] responses={NetworkTest.answer(plain,30),NetworkTest.answer(edns,30)};
        var bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();
        bean.setThreadAllocatedMemoryEnabled(true);long id=Thread.currentThread().getId();
        int ops=1000000;long[] times=new long[5],alloc=new long[5];
        for(int run=-3;run<5;run++){
            long sum=0,a=bean.getThreadAllocatedBytes(id),start=System.nanoTime();
            for(int i=0;i<ops;i++){int j=i%5==0?1:0;byte[] r=Dns.fitUdp(queries[j],parsed[j],responses[j],1452);sum+=r.length;}
            long elapsed=System.nanoTime()-start,bytes=bean.getThreadAllocatedBytes(id)-a;
            if(sum!=ops/5L*(4L*responses[0].length+responses[1].length))throw new AssertionError("length");sink=sum;
            if(run>=0){times[run]=elapsed;alloc[run]=bytes;}
        }
        Arrays.sort(times);Arrays.sort(alloc);
        System.out.printf(Locale.ROOT,"fitUdp 80%% plain 20%% EDNS median ns/op=%.2f bytes/op=%.2f%n",times[2]/(double)ops,alloc[2]/(double)ops);
    }
}
