package fr.pepouz.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Deterministic, offline regression campaign. No network or Android data. */
public final class DeepSecurityTest {
    private static int checks;
    private static void ok(boolean b) { if (!b) throw new AssertionError("deep security " + (checks+1)); checks++; }
    interface Io { void run() throws IOException; }
    private static void fails(Io io) throws IOException {
        try { io.run(); } catch(IOException expected) { ok(true); return; }
        throw new AssertionError("Expected IOException");
    }
    public static void main(String[] args) throws Exception {
        Random random = new Random(164);
        for (int i=0;i<10000;i++) {
            byte[] data = new byte[random.nextInt(1025)]; random.nextBytes(data);
            RuleParser.Parsed p = RuleParser.parseBoth(new ByteArrayInputStream(data));
            for (String d:p.deny) ok(d.equals(RuleParser.domain(d)));
            for (String d:p.allow) ok(d.equals(RuleParser.domain(d)));
            ok(p.deny.size()+p.allow.size()<=data.length);
        }
        for (int i=0;i<10000;i++) {
            byte[] q=NetworkTest.query();
            byte[] r=NetworkTest.answer(q,60);
            // Mutate only transaction id; mismatch must never enter the cache.
            r[0]=(byte)(q[0]^1);r[1]=(byte)random.nextInt(256);
            DnsCache cache=new DnsCache(4,4096,()->0L);
            cache.put(q,r);ok(cache.size()==0);ok(cache.get(q)==null);
            byte[] valid=NetworkTest.answer(q,60);cache.put(q,valid);ok(cache.size()==1);
            byte[] returned=cache.get(q);ok(returned!=null&&Dns.validResponse(q,returned));
            returned[0]^=1;ok(Dns.validResponse(q,cache.get(q)));
        }
        for(int size:new int[]{0,1,8191,8192,8193,16384}){
            byte[] bytes=new byte[size];random.nextBytes(bytes);
            ok(Arrays.equals(bytes,Net.read(new ByteArrayInputStream(bytes),size)));
            if(size>0)fails(()->Net.read(new ByteArrayInputStream(bytes),size-1));
        }
        InputStream stalled=new InputStream(){public int read(){return 0;} int calls;public int read(byte[] b,int o,int l){return calls++==0?0:-1;}};
        fails(()->Net.read(stalled,1));
        InputStream invalid=new InputStream(){public int read(){return 0;}int calls;public int read(byte[] b,int o,int l){return calls++==0?l+1:-1;}};
        fails(()->Net.read(invalid,65536));
        Thread.currentThread().interrupt();try{fails(()->Net.read(new ByteArrayInputStream(new byte[0]),0));}finally{Thread.interrupted();}
        String list="||ads.example.net^\n@@||safe.ads.example.net^\n"+"x".repeat(4097)+"\n||tracker.example.net^\n";
        RuleParser.Parsed p=RuleParser.parseBoth(new ByteArrayInputStream(list.getBytes(StandardCharsets.UTF_8)));
        ok(p.deny.equals(Set.of("ads.example.net","tracker.example.net")));ok(p.allow.equals(Set.of("safe.ads.example.net")));
        System.out.println("Deep security: "+checks+" assertions OK; 10000 random rule inputs, 10000 cache isolation cases");
    }
}
