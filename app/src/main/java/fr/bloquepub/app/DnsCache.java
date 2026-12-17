package fr.bloquepub.app;

import java.util.*;
import java.util.function.LongSupplier;

/** Bounded positive DNS cache. Exact wire query (except ID), monotonic TTL aging.
 * Only standard IN queries without additional records are cached; negative, EDNS,
 * truncated and authenticated messages are deliberately not cached. */
public final class DnsCache {
    private static final int MAX_TTL=300;
    private final int limit, byteLimit;
    private final LongSupplier clock;
    private int bytes;
    private final LinkedHashMap<Key,Entry> entries=new LinkedHashMap<>(16,.75f,true);
    private final Key lookup=new Key(); // Monitor-confined; never inserted or retained between lookups.
    private static final class Key {
        private byte[] data; private int hash;
        Key(){}
        // Borrow only for synchronous lookups; stored keys own their bytes.
        Key(byte[] q){bind(q.clone());}
        private void bind(byte[] q){data=q;int h=31*31;for(int i=2;i<q.length;i++)h=31*h+q[i];hash=h;}
        private void release(){data=null;hash=0;}
        public int hashCode(){return hash;}
        public boolean equals(Object o){if(!(o instanceof Key))return false;byte[] other=((Key)o).data;if(data.length!=other.length)return false;for(int i=2;i<data.length;i++)if(data[i]!=other[i])return false;return true;}
    }
    private static final class Entry {
        final byte[] wire; final int[] offsets; final long time, ttl; final int size;
        Entry(byte[] w,int[] o,long t,long ttl,int size){wire=w.clone();offsets=o;time=t;this.ttl=ttl;this.size=size;}
    }
    public DnsCache(int limit,int byteLimit,LongSupplier clock){if(limit<1||byteLimit<1)throw new IllegalArgumentException();this.limit=limit;this.byteLimit=byteLimit;this.clock=Objects.requireNonNull(clock);}
    // Reject unsupported headers before allocating a parsed domain (notably EDNS queries).
    static Dns.Question eligibleQuestion(byte[] q){
        if(q==null||q.length<17||q[3]!=0||(q[2]&255)>1||Dns.u16(q,6)!=0||Dns.u16(q,8)!=0||Dns.u16(q,10)!=0)return null;
        Dns.Question a=Dns.question(q);return a!=null&&a.end==q.length&&Dns.u16(q,a.end-2)==1?a:null;
    }
    public synchronized void clear(){entries.clear();bytes=0;}
    public synchronized int size(){return entries.size();}
    private void remove(Key k){Entry e=entries.remove(k);if(e!=null)bytes-=e.size;}
    // All callers hold the cache monitor. The temporary probe never owns or
    // retains the caller's bytes and must not enter the stored key set.
    private void removeQuery(byte[] q){
        lookup.bind(q);
        try{remove(lookup);}finally{lookup.release();}
    }
    /** A higher-level DNS policy rejected a cached/raw reply. Drop only this query. */
    synchronized void discard(byte[] q){if(q!=null&&q.length>=17&&q.length<=271)removeQuery(q);}
    public synchronized byte[] get(byte[] q){return get(q,null);}
    synchronized byte[] get(byte[] q,NetworkDiagnostics diagnostics){
        // Every stored key has passed eligibleQuestion and owns its wire bytes.
        // An exact hit (excluding transaction ID) therefore needs no name parsing.
        // Bound lookup work to the maximum uncompressed question (12+255+4).
        if(q==null||q.length<17||q.length>271||q[3]!=0||(q[2]&255)>1
                ||Dns.u16(q,6)!=0||Dns.u16(q,8)!=0||Dns.u16(q,10)!=0){
            record(diagnostics,NetworkDiagnostics.CacheResult.BYPASS);return null;
        }
        Entry e;
        lookup.bind(q);
        try{e=entries.get(lookup);}finally{lookup.release();}
        if(e==null){
            // Classification is only used by diagnostic counters. A miss never
            // returns data; admission still requires eligibleQuestion in put.
            if(diagnostics!=null)record(diagnostics,!eligibleMiss(q)
                ?NetworkDiagnostics.CacheResult.BYPASS:NetworkDiagnostics.CacheResult.ABSENT);
            return null;
        }
        long elapsed=clock.getAsLong()-e.time;long age=ageSeconds(elapsed);
        if(elapsed<0||age>=e.ttl){removeQuery(q);record(diagnostics,NetworkDiagnostics.CacheResult.EXPIRED);return null;}
        byte[] r=e.wire.clone();r[0]=q[0];r[1]=q[1];for(int p:e.offsets)put32(r,p,Math.max(0,u32(r,p)-age));
        record(diagnostics,NetworkDiagnostics.CacheResult.HIT);return r;
    }
    // Called only after get's standard-header and length checks. The absence
    // of declared records makes exact question end equivalent to envelope validation.
    private static boolean eligibleMiss(byte[] q){
        int end=Dns.scanQuestion(q,null);
        return end==q.length&&Dns.u16(q,end-2)==1;
    }
    private static long ageSeconds(long elapsed){return elapsed/1000+(elapsed%1000==0?0:1);}
    /** Drop expired wire data at idle as well as on lookup. No cache-hit/miss event
     * is recorded for housekeeping; live entries and their LRU order are preserved. */
    synchronized void pruneExpired(NetworkDiagnostics diagnostics){
        if(entries.isEmpty())return;
        long now=clock.getAsLong();
        Iterator<Entry> it=entries.values().iterator();
        boolean changed=false;
        while(it.hasNext()){
            Entry e=it.next();long elapsed=now-e.time;
            if(elapsed<0||ageSeconds(elapsed)>=e.ttl){bytes-=e.size;it.remove();changed=true;}
        }
        if(changed)reportOccupancy(diagnostics);
    }
    private void record(NetworkDiagnostics d,NetworkDiagnostics.CacheResult r){if(d!=null)d.cacheLookup(r,entries.size(),bytes);}
    synchronized void reportOccupancy(NetworkDiagnostics d){if(d!=null)d.cacheOccupancy(entries.size(),bytes);}
    public synchronized void put(byte[] q,byte[] r){
        Dns.Question a=eligibleQuestion(q);
        if(a==null||!Dns.validResponse(q,r,a))return;
        putValidated(q,r,a);
    }
    /** Internal resolver path: the same query and response have just passed
     * full DNS envelope validation. Preserve the public put boundary and all
     * cache-specific eligibility, byte ownership, TTL and replacement checks. */
    synchronized void putValidated(byte[] q,byte[] r,Dns.Question a){
        if(a==null||!a.matches(q)||q.length<17||q.length>271||a.end!=q.length||q[3]!=0||(q[2]&255)>1||
                Dns.u16(q,6)!=0||Dns.u16(q,8)!=0||Dns.u16(q,10)!=0||Dns.u16(q,a.end-2)!=1||(r[2]&2)!=0)return;
        int p=a.end;if(p>r.length)return;
        // Exact question bytes preserve case and prevent reuse of a different wire layout.
        for(int i=12;i<p;i++)if(q[i]!=r[i])return;
        // A complete subsequent NXDOMAIN or NOERROR response supersedes a cached
        // positive answer, even when the new response is not itself cacheable.
        // Temporary errors and truncated responses do not invalidate it.
        int code=r[3]&15;if(code!=0&&code!=3)return;
        removeQuery(q);
        if(code!=0||Dns.u16(r,6)==0||r.length>16384)return;
        int count=Dns.u16(r,6)+Dns.u16(r,8)+Dns.u16(r,10);if(count>512)return;
        int[] offsets=new int[count];long ttl=MAX_TTL;
        for(int i=0;i<count;i++){p=skipName(r,p);if(p<0||p+10>r.length)return;int type=Dns.u16(r,p),len=Dns.u16(r,p+8);if(type==41||type==250||type==24)return;long t=u32(r,p+4);if(t==0||t>0x7fffffffL)return;offsets[i]=p+4;ttl=Math.min(ttl,t);p+=10+len;if(p>r.length)return;}
        if(p!=r.length)return;Key k=new Key(q);int size=q.length+r.length+4*count+128;if(size>byteLimit)return;Entry e=new Entry(r,offsets,clock.getAsLong(),ttl,size);entries.put(k,e);bytes+=size;
        while(entries.size()>limit||bytes>byteLimit)remove(entries.keySet().iterator().next());
    }
    // Validate compressed name chains, including backward pointers, bounds and expanded size.
    static int skipName(byte[] r,int start){return Dns.skipWireName(r,start);}
    static long u32(byte[] b,int p){return ((long)Dns.u16(b,p)<<16)|Dns.u16(b,p+2);}
    static void put32(byte[] b,int p,long n){Dns.put(b,p,(int)(n>>>16));Dns.put(b,p+2,(int)n);}
}
