package fr.pepouz.app;

import java.util.Arrays;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/** Shared cache with disjoint worker keys, deterministic expiry and telemetry. */
public final class CacheMixedTest {
    static byte[] query(int key) {
        byte[] q=NetworkTest.query();
        q[13]=(byte)('a'+key%26); q[15]=(byte)('a'+key/26%26);
        q[16]=(byte)('a'+key/676%26); return q;
    }
    static byte[] edns(byte[] q) {
        byte[] e=Arrays.copyOf(q,q.length+11); Dns.put(e,10,1);
        Dns.put(e,q.length+1,41); Dns.put(e,q.length+3,1232); return e;
    }
    static void require(boolean value) {if(!value)throw new AssertionError("Mixed cache invariant");}
    public static void main(String[] args) throws Exception {
        AtomicLong clock=new AtomicLong(); DnsCache cache=new DnsCache(32,8192,clock::get);
        NetworkDiagnostics d=new NetworkDiagnostics();
        for(int i=0;i<4;i++) {byte[] q=query(i);cache.put(q,NetworkTest.answer(q,1));}
        clock.set(1000);
        for(int i=0;i<4;i++) require(cache.get(query(i),d)==null);
        ExecutorService pool=Executors.newFixedThreadPool(4);
        CountDownLatch start=new CountDownLatch(1);
        try {
            java.util.List<Future<?>> futures=new java.util.ArrayList<>();
            for(int worker=0;worker<4;worker++) {final int w=worker;
                futures.add(pool.submit(()->{start.await();byte[] q=query(10+w), miss=query(20+w), e=edns(q);
                    for(int i=0;i<10000;i++) {
                        q[0]=(byte)i; q[1]=(byte)(i>>>8);
                        cache.put(q,NetworkTest.answer(q,30));
                        byte[] hit=cache.get(q,d);
                        require(hit!=null&&hit[0]==q[0]&&hit[1]==q[1]&&hit[hit.length-1]==4);
                        hit[hit.length-1]=0;
                        require(cache.get(miss,d)==null);require(cache.get(e,d)==null);
                    }return null;}));
            }
            start.countDown();for(Future<?> f:futures)f.get(20,TimeUnit.SECONDS);
        } finally {pool.shutdownNow();}
        NetworkDiagnostics.Snapshot s=d.snapshot();
        require(Arrays.equals(s.cacheReasons,new long[]{40000,40000,4,40000}));
        require(cache.size()==4&&s.cacheEntries==4&&s.cacheBytes<=8192);
        for(int i=0;i<100;i++){byte[] q=query(100+i);cache.put(q,NetworkTest.answer(q,30));require(cache.size()<=32);}
        require(cache.get(query(10))==null);require(cache.get(query(199))!=null);
        cache.clear();require(cache.size()==0);
        System.out.println("Mixed cache: 120000 concurrent lookups, 4 expirations, 100 saturation inserts OK");
    }
}
