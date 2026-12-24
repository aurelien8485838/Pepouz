package fr.pepouz.app;
import java.util.Arrays;
import java.util.Random;
import java.util.Locale;
/** Host-only checksum workload, identical data and seeds for both source trees. */
public final class PacketChecksumBenchmark {
    private static volatile long sink;
    public static void main(String[] args){
        Random random=new Random(143);
        byte[][] data=new byte[256][1536];
        for(byte[] b:data)random.nextBytes(b);
        for(int size:new int[]{32,128,512,1472}){
            int ops=200000; long[] times=new long[5];
            for(int run=-3;run<5;run++){
                long sum=0,start=System.nanoTime();
                for(int i=0;i<ops;i++)sum+=Packet.checksum(data[i&255],i&7,size+(i&1),17+(i&1023));
                long elapsed=System.nanoTime()-start;sink=sum;
                if(run>=0)times[run]=elapsed;
            }
            Arrays.sort(times);
            System.out.printf(Locale.ROOT,"size=%d median_ns=%.2f checksum=%d%n",size,times[2]/(double)ops,sink);
        }
    }
}
