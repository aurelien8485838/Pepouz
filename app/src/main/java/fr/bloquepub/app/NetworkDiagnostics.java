package fr.bloquepub.app;

/** Bounded, process-local aggregate counters. No addresses, queries or history. */
public final class NetworkDiagnostics {
    public static final int UDP4=0, UDP6=1, TCP4=2, TCP6=3;
    static final int[] BOUNDS={0,1,2,5,10,20,50,100,200,500,1000,2000,5000,10000,30000,300000};
    // A process starts with an empty diagnostic object, not an observed tunnel.
    // Synthetic test instances keep the same raw counter behaviour.
    private final boolean tunnel;
    private final AdvertisingCounter lifetimeAdvertising;
    private long advertisingBlocked;
    public NetworkDiagnostics(){this(false);}
    private NetworkDiagnostics(boolean tunnel){this(tunnel,null);}
    private NetworkDiagnostics(boolean tunnel,AdvertisingCounter lifetimeAdvertising){this.tunnel=tunnel;this.lifetimeAdvertising=lifetimeAdvertising;}
    static NetworkDiagnostics forTunnel(){return new NetworkDiagnostics(true);}
    static NetworkDiagnostics forTunnel(AdvertisingCounter counter){return new NetworkDiagnostics(true,counter);}
    boolean hasTunnel(){return tunnel;}
    /** -1 means no tunnel has been established in this process. */
    long blockedForUi(){return tunnel?blocked():-1;}
    private final long[][] rows=new long[4][7];
    private final int[] sessions=new int[2];
    private final long[] tcpPolls=new long[2];
    public synchronized void tcpPoll(int family){int i=channel(false,family);tcpPolls[i]=plus(tcpPolls[i],1);}
    /** Publish one TCP polling cycle atomically, with a single monitor acquisition. */
    synchronized void tcpCycle(int family,int count){
        int i=channel(false,family);
        sessions[i]=Math.max(0,Math.min(4,count));
        tcpPolls[i]=plus(tcpPolls[i],1);
    }
    private long rejectedPackets,cacheHits,cacheMisses;
    enum DnsFailure { INVALID_QUERY, RESOLUTION, RULES_CHANGED, INVALID_ALIAS, SERVFAIL, REFUSED, OTHER }
    private final long[] dnsFailures=new long[DnsFailure.values().length];
    enum CacheResult { HIT, ABSENT, EXPIRED, BYPASS }
    private final long[] cacheReasons=new long[CacheResult.values().length];
    private int cacheEntries,cacheBytes;
    private long upstreamCount,upstreamInvalid,upstreamSum,upstreamMax;
    private final long[] upstreamHist=new long[BOUNDS.length];
    synchronized void cacheOccupancy(int entries,int bytes){cacheEntries=entries;cacheBytes=bytes;}
    synchronized void cacheLookup(CacheResult result,int entries,int bytes){
        cache(result==CacheResult.HIT);cacheReasons[result.ordinal()]=plus(cacheReasons[result.ordinal()],1);cacheOccupancy(entries,bytes);
    }
    synchronized void upstream(boolean valid,long millis){
        long ms=Math.max(0,Math.min(millis,300000));int bucket=0;while(ms>BOUNDS[bucket])bucket++;
        upstreamHist[bucket]=plus(upstreamHist[bucket],1);upstreamCount=plus(upstreamCount,1);
        if(!valid)upstreamInvalid=plus(upstreamInvalid,1);upstreamSum=plus(upstreamSum,ms);upstreamMax=Math.max(upstreamMax,ms);
    }
    private final long[][] hist=new long[4][BOUNDS.length];
    private final long[] reasons=new long[PacketReason.values().length];
    public synchronized void cache(boolean hit){if(hit)cacheHits=plus(cacheHits,1);else cacheMisses=plus(cacheMisses,1);}

    public static int channel(boolean tcp,int family){
        if(family!=4&&family!=6)throw new IllegalArgumentException("family");
        return (tcp?2:0)+(family==6?1:0);
    }
    private static long plus(long a,long b){return Long.MAX_VALUE-a<b?Long.MAX_VALUE:a+b;}
    public synchronized void complete(int channel,boolean blocked,boolean failed,long millis){
        completeLocked(channel,blocked,failed,millis);
    }
    private void completeLocked(int channel,boolean blocked,boolean failed,long millis){
        long[] r=rows[channel];r[0]=plus(r[0],1);
        if(blocked)r[1]=plus(r[1],1);
        if(failed)r[2]=plus(r[2],1);
        long ms=Math.max(0,Math.min(millis,300000));
        int bucket=0;while(ms>BOUNDS[bucket])bucket++;hist[channel][bucket]=plus(hist[channel][bucket],1);r[3]=plus(r[3],ms);r[4]=Math.max(r[4],ms);
    }
    /** Count the final policy decision, not an intermediate generation or an upstream
     * NXDOMAIN. Synthetic/legacy boolean-only completions never enter the lifetime counter. */
    void completeClassified(int channel,FilterIndex.Decision decision,boolean failed,long millis){
        completeClassified(channel,decision,failed,millis,DnsFailure.OTHER);
    }
    void completeClassified(int channel,FilterIndex.Decision decision,boolean failed,long millis,DnsFailure reason){
        boolean ad=decision==FilterIndex.Decision.ADVERTISING&&!failed;
        synchronized(this){
            completeLocked(channel,decision!=FilterIndex.Decision.ALLOW,failed,millis);
            if(failed)dnsFailures[reason.ordinal()]=plus(dnsFailures[reason.ordinal()],1);
            if(ad)advertisingBlocked=plus(advertisingBlocked,1);
        }
        if(ad&&lifetimeAdvertising!=null)lifetimeAdvertising.record();
    }
    synchronized long advertisingBlocked(){return advertisingBlocked;}
    public synchronized void rejected(int channel){rows[channel][5]=plus(rows[channel][5],1);}
    public synchronized void dropped(int channel){rows[channel][6]=plus(rows[channel][6],1);}
    public synchronized void invalidPacket(){invalidPacket(PacketReason.OTHER);}
    public synchronized void invalidPacket(PacketReason reason){rejectedPackets=plus(rejectedPackets,1);reasons[reason.ordinal()]=plus(reasons[reason.ordinal()],1);}
    public synchronized void sessions(int family,int count){sessions[channel(false,family)]=Math.max(0,Math.min(4,count));}
    /** Cheap UI counter: no snapshot or array allocations. */
    public synchronized long blocked(){long n=0;for(long[] r:rows)n=plus(n,r[1]);return n;}
    /** One immutable aggregate instead of copying histograms and per-channel arrays
     * for passive sampling. All fields are taken under the same monitor. */
    static final class PassiveTotals {
        final long total,blocked,failed,rejected,lost,invalid,polls4,polls6;
        PassiveTotals(long total,long blocked,long failed,long rejected,long lost,long invalid,long polls4,long polls6){
            this.total=total;this.blocked=blocked;this.failed=failed;this.rejected=rejected;this.lost=lost;this.invalid=invalid;this.polls4=polls4;this.polls6=polls6;
        }
        long polls(){return plus(polls4,polls6);}
    }
    synchronized PassiveTotals passiveTotals(){
        long total=0,blocked=0,failed=0,rejected=0,lost=0;
        for(long[] r:rows){total=plus(total,r[0]);blocked=plus(blocked,r[1]);failed=plus(failed,r[2]);rejected=plus(rejected,r[5]);lost=plus(lost,r[6]);}
        return new PassiveTotals(total,blocked,failed,rejected,lost,rejectedPackets,tcpPolls[0],tcpPolls[1]);
    }
    public synchronized Snapshot snapshot(){
        long[][] copy=new long[4][];for(int i=0;i<4;i++)copy[i]=rows[i].clone();
        long[][] h=new long[4][];for(int i=0;i<4;i++)h[i]=hist[i].clone();return new Snapshot(copy,sessions.clone(),rejectedPackets,h,reasons.clone(),cacheHits,cacheMisses,tcpPolls.clone(),cacheReasons.clone(),cacheEntries,cacheBytes,new long[]{upstreamCount,upstreamInvalid,upstreamSum,upstreamMax},upstreamHist.clone(),dnsFailures.clone());
    }
    public static final class Snapshot {
        public final long[][] rows;public final int[] sessions;public final long invalidPackets;
        public final long[][] histogram;public final long[] packetReasons;public final long cacheHits,cacheMisses;public final long[] tcpPolls;
        public final long[] cacheReasons,upstream,upstreamHistogram,dnsFailures;public final int cacheEntries,cacheBytes;
        private Snapshot(long[][] r,int[] s,long p,long[][] h,long[] reasons,long hits,long misses,long[] polls,long[] cr,int ce,int cb,long[] up,long[] uh,long[] df){rows=r;sessions=s;invalidPackets=p;histogram=h;packetReasons=reasons;cacheHits=hits;cacheMisses=misses;tcpPolls=polls;cacheReasons=cr;cacheEntries=ce;cacheBytes=cb;upstream=up;upstreamHistogram=uh;dnsFailures=df;}
        /** Upper bound of nearest-rank histogram percentile; -1 if no data. */
        public int percentile(int c,int percent){if(percent<1||percent>100)throw new IllegalArgumentException();long n=rows[c][0];if(n==0)return -1;long rank=(n/100)*percent+((n%100)*percent+99)/100,sum=0;for(int i=0;i<BOUNDS.length;i++){sum=plus(sum,histogram[c][i]);if(sum>=rank)return BOUNDS[i];}return BOUNDS[BOUNDS.length-1];}
        public int upstreamPercentile(int percent){if(percent<1||percent>100)throw new IllegalArgumentException();long n=upstream[0];if(n==0)return -1;long rank=(n/100)*percent+((n%100)*percent+99)/100,sum=0;for(int i=0;i<BOUNDS.length;i++){sum=plus(sum,upstreamHistogram[i]);if(sum>=rank)return BOUNDS[i];}return BOUNDS[BOUNDS.length-1];}
        public String details(){StringBuilder b=new StringBuilder("Cache consultations hit/miss: ").append(cacheHits).append(" / ").append(cacheMisses).append("\nCycles TCP IPv4/IPv6 cumulés: ").append(tcpPolls[0]).append(" / ").append(tcpPolls[1]);for(CacheResult r:CacheResult.values())b.append("\nCache ").append(r.name()).append(": ").append(cacheReasons[r.ordinal()]);
        b.append("\nCache entrées/octets estimés: ").append(cacheEntries).append(" / ").append(cacheBytes);
        b.append("\nRésolveur distant appels/réponses non valides ou exceptions: ").append(upstream[0]).append(" / ").append(upstream[1]);
        b.append("\nRésolveur distant moyenne/max ms: ").append(upstream[0]==0?-1:upstream[2]/upstream[0]).append(" / ").append(upstream[0]==0?-1:upstream[3]);
        b.append("\nRésolveur distant P50/P95/P99 bornes supérieures ms: ").append(upstreamPercentile(50)).append('/').append(upstreamPercentile(95)).append('/').append(upstreamPercentile(99));
        for(DnsFailure r:DnsFailure.values())b.append("\nÉchecs DNS classés ").append(r.name()).append(": ").append(dnsFailures[r.ordinal()]);
        for(PacketReason r:PacketReason.values())b.append("\nPaquets ").append(r.name()).append(": ").append(packetReasons[r.ordinal()]);for(int i=0;i<4;i++)b.append("\n").append(new String[]{"UDP4","UDP6","TCP4","TCP6"}[i]).append(" P50/P95/P99 bornes supérieures ms (-1=N/A): ").append(percentile(i,50)).append('/').append(percentile(i,95)).append('/').append(percentile(i,99));return b.toString();}
        public long blocked(){long n=0;for(long[] r:rows)n=plus(n,r[1]);return n;}
        public long completed(){long n=0;for(long[] r:rows)n=plus(n,r[0]);return n;}
        public long failed(){long n=0;for(long[] r:rows)n=plus(n,r[2]);return n;}
        public long mean(int c){return rows[c][0]==0?0:rows[c][3]/rows[c][0];}
    }
}
