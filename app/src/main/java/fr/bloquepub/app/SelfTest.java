package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/** Portable, bounded diagnostics: no live rule changes, no live tunnel writes. */
final class SelfTest {
    enum Status { PASS, FAIL, SKIP, WARN, INFO }
    enum Scope { SYNTHETIC, LIVE_SNAPSHOT, NETWORK_OUTSIDE_TUNNEL }
    interface Check { String run() throws Exception; }
    static final class Report {
        static final class Entry {
            final String id,detail;
            final Scope scope;
            final Status status;
            final Long durationMs;
            Entry(String id,Scope scope,Status status,String detail,Long durationMs){
                this.id=id;this.scope=scope;this.status=status;this.detail=detail;this.durationMs=durationMs;
            }
        }
        private final List<Entry> entries=new ArrayList<>();
        private final Map<String,Long> metrics=new LinkedHashMap<>();
        Map<String,Long> metrics(){return Collections.unmodifiableMap(new LinkedHashMap<>(metrics));}
        void metric(String id,long value){if(value<0||metrics.containsKey(id))throw new IllegalArgumentException("Invalid metric");metrics.put(id,value);}
        void benchmarkMetric(String id,BenchmarkCheck test){
            measure(id,()->{BenchmarkSample sample=test.run();if(!Thread.currentThread().isInterrupted())metric(id,sample.p50);return sample.text;});
        }
        List<Entry> snapshot(){return Collections.unmodifiableList(new ArrayList<>(entries));}
        void merge(Report other){for(Entry e:other.snapshot())add(e.id,e.scope,e.status,e.detail,e.durationMs);for(Map.Entry<String,Long> m:other.metrics().entrySet())metric(m.getKey(),m.getValue());}
        int pass,fail,skip,warn,info;
        void add(String id,Status status,String detail){add(id,Scope.SYNTHETIC,status,detail,null);}
        void add(String id,Scope scope,Status status,String detail){add(id,scope,status,detail,null);}
        private void add(String id,Scope scope,Status status,String detail,Long durationMs){
            entries.add(new Entry(id,scope,status,detail,durationMs));
            switch(status){
                case PASS: pass++;break;
                case FAIL: fail++;break;
                case SKIP: skip++;break;
                case WARN: warn++;break;
                case INFO: info++;break;
            }
        }
        void check(String id,Check test){check(id,Scope.SYNTHETIC,test);}
        void check(String id,Scope scope,Check test){execute(id,scope,Status.PASS,test);}
        void measure(String id,Check test){execute(id,Scope.SYNTHETIC,Status.INFO,test);}
        private void execute(String id,Scope scope,Status success,Check test){
            if(Thread.currentThread().isInterrupted()){add(id,scope,Status.SKIP,"Annulé");return;}
            long start=System.nanoTime();
            try{
                String detail=test.run();
                boolean cancelled=Thread.currentThread().isInterrupted();
                add(id,scope,cancelled?Status.SKIP:success,cancelled?"Annulé":detail,elapsed(start));
            }catch(InterruptedException e){
                Thread.currentThread().interrupt();
                add(id,scope,Status.SKIP,"Annulé",elapsed(start));
            }catch(Exception|LinkageError|AssertionError e){
                boolean cancelled=e instanceof InterruptedIOException&&Thread.currentThread().isInterrupted();
                add(id,scope,cancelled?Status.SKIP:Status.FAIL,cancelled?"Annulé":e.getClass().getSimpleName(),elapsed(start));
            }
        }
        private static long elapsed(long start){return Math.max(0L,(System.nanoTime()-start)/1000000);}
        String text(){
            StringBuilder b=new StringBuilder("Automatique : ").append(pass).append(" PASS / ").append(fail).append(" FAIL / ").append(skip).append(" SKIP / ").append(warn).append(" WARN / ").append(info).append(" INFO\n");
            for(Entry e:entries){
                b.append(e.id).append(" | ").append(e.status).append(" | ").append(e.detail);
                if(e.durationMs!=null)b.append(" (").append(e.durationMs).append(" ms)");
                b.append('\n');
            }
            return b.toString();
        }
        /** Versioned machine-readable core; Android metadata and export are separate. */
        String json(){
            StringBuilder b=new StringBuilder("{\"schema\":\"pepouze.selftest.v1\",\"summary\":{\"pass\":").append(pass)
                .append(",\"fail\":").append(fail).append(",\"skip\":").append(skip).append(",\"warn\":").append(warn).append(",\"info\":").append(info)
                .append("},\"tests\":[");
            boolean first=true;
            for(Entry e:entries){
                if(!first)b.append(',');first=false;
                b.append("{\"id\":");quote(b,e.id);
                b.append(",\"scope\":");quote(b,e.scope.name());
                b.append(",\"status\":");quote(b,e.status.name());
                b.append(",\"duration_ms\":").append(e.durationMs==null?"null":e.durationMs.toString());
                b.append(",\"detail\":");quote(b,e.detail);b.append('}');
            }
            return b.append("]}").toString();
        }
        /** CSV v1: explicit scope/status, blank duration means unavailable. */
        String csv(){
            StringBuilder b=new StringBuilder("schema,id,scope,status,duration_ms,detail\r\n");
            for(Entry e:entries){
                String[] fields={"pepouze.selftest.csv.v1",e.id,e.scope.name(),e.status.name(),e.durationMs==null?"":e.durationMs.toString(),e.detail};
                for(int i=0;i<fields.length;i++){if(i>0)b.append(',');b.append(AuditExport.cell(fields[i]));}
                b.append("\r\n");
            }
            return b.toString();
        }
        private static void quote(StringBuilder b,String value){
            b.append('"');
            for(int i=0;i<value.length();i++){
                char c=value.charAt(i);
                if(c=='"'||c=='\\')b.append('\\').append(c);
                else if(c<32||Character.isSurrogate(c)){
                    b.append("\\u");for(int shift=12;shift>=0;shift-=4)b.append(Character.forDigit((c>>>shift)&15,16));
                }else b.append(c);
            }
            b.append('"');
        }
    }
    static void require(boolean value)throws IOException{if(!value)throw new IOException("Assertion");}
    static byte[] query(String name,int type)throws IOException{
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        o.write(new byte[]{12,34,1,0,0,1,0,0,0,0,0,0});
        for(String label:name.split("\\.")){byte[] b=label.getBytes(StandardCharsets.US_ASCII);o.write(b.length);o.write(b);}
        o.write(new byte[]{0,(byte)(type>>>8),(byte)type,0,1});return o.toByteArray();
    }
    static byte[] answer(byte[] q){byte[] r=Arrays.copyOf(Dns.error(q,Dns.question(q),0),q.length+16);Dns.put(r,6,1);int i=q.length;r[i]=(byte)0xc0;r[i+1]=12;Dns.put(r,i+2,1);Dns.put(r,i+4,1);Dns.put(r,i+8,30);Dns.put(r,i+10,4);r[i+12]=(byte)192;r[i+14]=2;r[i+15]=1;return r;}
    static byte[] packet(int family,byte[] q){
        int h=family==4?20:40;byte[] b=new byte[h+8+q.length];byte[] server=family==4?Packet.SERVER:Packet.SERVER6;
        int src=family==4?12:8,dst=family==4?16:24;System.arraycopy(server,0,b,src,server.length);b[src+server.length-1]=1;System.arraycopy(server,0,b,dst,server.length);
        if(family==4){b[0]=0x45;Dns.put(b,2,b.length);b[8]=64;b[9]=17;Dns.put(b,10,Packet.checksum(b,0,h,0));}else{b[0]=0x60;Dns.put(b,4,b.length-h);b[6]=17;b[7]=64;}
        Dns.put(b,h,49152);Dns.put(b,h+2,53);Dns.put(b,h+4,8+q.length);System.arraycopy(q,0,b,h+8,q.length);int sum=17+8+q.length;for(int i=src;i<dst+server.length;i+=2)sum+=Dns.u16(b,i);int c=Packet.checksum(b,h,8+q.length,sum);Dns.put(b,h+6,c==0?65535:c);return b;
    }
    static void offline(Report r,RuleParser.Parsed rules,Predicate<String> live){
        FilterIndex index=new FilterIndex(rules.deny,rules.allow);
        r.check("FILTER-BUILTIN",()->{require(!rules.deny.isEmpty());int n=0;for(String d:rules.deny){require(index.blocked(d)&&index.blocked("sub."+d));n+=2;}return n+" décisions de blocage embarquées";});
        r.check("FILTER-EXCEPTION",()->{FilterIndex i=new FilterIndex(Collections.singleton("example.test"),Collections.singleton("safe.example.test"));require(i.blocked("ads.example.test")&&!i.blocked("sub.safe.example.test")&&!i.blocked("notexample.test"));return "Suffixes et exceptions";});
        r.check("DNS-PARSER",()->{byte[] q=query("example.com",1);require(Dns.question(q).name.equals("example.com")&&Dns.question(new byte[8])==null);byte[] a=answer(q);require(Dns.validResponse(q,a));a[0]^=1;require(!Dns.validResponse(q,a));return "Requête valide, invalide et ID incorrect";});
        for(int ch=0;ch<4;ch++){final int c=ch;r.check("POLICY-"+ch,()->{
            RuleRuntime policy=new RuleRuntime();
            NetworkDiagnostics s=new NetworkDiagnostics();int[] calls={0};Resolver resolver=new Resolver(q->{calls[0]++;return Dns.error(q,Dns.question(q),0);},()->0L,()->policy.current().generation());
            for(int type:new int[]{1,28,65}){
                byte[] q=query("ads.example.test",type);
                policy.replaceBase(Collections.singleton("ads.example.test"),Collections.emptySet(),false,()->{});
                require((DnsPolicy.resolveCurrent(q,policy::current,resolver,s,c,()->0L)[3]&15)==3);
                policy.replaceBase(Collections.emptySet(),Collections.emptySet(),false,()->{});
                require((DnsPolicy.resolveCurrent(q,policy::current,resolver,s,c,()->0L)[3]&15)==0);
            }
            require(calls[0]==3&&s.snapshot().rows[c][0]==6&&s.snapshot().rows[c][1]==3);return "6 décisions simulées et compteurs locaux";});}
        for(int f:new int[]{4,6})r.check("UDP-IP"+f,()->{byte[] q=query("example.com",1),p=packet(f,q);Packet parsed=Packet.parse(p,p.length);require(parsed!=null&&parsed.ipv6==(f==6)&&Arrays.equals(q,parsed.query));byte[] a=parsed.response(answer(q));int h=f==4?20:40;require(Dns.u16(a,h)==53&&Dns.u16(a,h+2)==49152&&Dns.validResponse(q,Arrays.copyOfRange(a,h+8,a.length)));return "Paquet synthétique analysé et réponse générée (sans TUN)";});
        r.check("CACHE-TTL",()->{long[] t={0};DnsCache cache=new DnsCache(2,4096,()->t[0]);byte[] q=query("example.com",1);cache.put(q,answer(q));require(cache.size()==1&&cache.get(q)!=null);t[0]=31000;require(cache.get(q)==null);return "Insertion, lecture et expiration";});
        r.check("TCP-FRAME",()->{byte[] q=query("example.com",1),frame=TcpDnsFraming.encode(q);TcpDnsFraming p=new TcpDnsFraming(65535);int[] n={0};for(int i=0;i<frame.length;i++)p.feed(frame,i,1,x->{require(Arrays.equals(q,x));n[0]++;});require(n[0]==1&&p.atBoundary());return "Trame fragmentée reconstituée";});
        r.check("TCP-FALLBACK",()->{TcpHealth h=new TcpHealth();h.ready(4);h.ready(6);require(h.state()==TcpHealth.State.READY&&h.fail());h.ready(4);require(h.state()==TcpHealth.State.DEGRADED&&!h.running());h.stop();require(h.state()==TcpHealth.State.STOPPED);return "Machine d’états isolée (pas une panne réelle)";});
        r.check("FILTER-BOUNDARY",()->{
            FilterIndex i=new FilterIndex(Collections.singleton("example.test"),Collections.singleton("safe.example.test"));
            require(i.blocked("example.test")&&i.blocked("a.example.test")&&!i.blocked("example.test.invalid")&&!i.blocked("safe.example.test"));
            return "Frontières de suffixe et priorité des exceptions";
        });
        r.check("DNS-TRUNCATED-REPLY",()->{
            byte[] q=query("example.test",1),a=answer(q);
            for(int n=0;n<a.length;n++)require(!Dns.validResponse(q,Arrays.copyOf(a,n)));
            return a.length+" préfixes incomplets rejetés";
        });
        for(int f:new int[]{4,6})r.check("UDP-REJECT-IP"+f,()->{
            byte[] p=packet(f,query("example.test",1));require(Packet.parse(p,p.length)!=null);
            byte[] corrupt=p.clone();corrupt[corrupt.length-1]^=1;require(Packet.parse(corrupt,corrupt.length)==null);
            require(Packet.parse(p,p.length-1)==null);
            byte[] noChecksum=p.clone();Dns.put(noChecksum,(f==4?20:40)+6,0);
            require((Packet.parse(noChecksum,noChecksum.length)!=null)==(f==4));
            return "Checksum altéré, longueur tronquée et checksum nul selon famille";
        });
        r.check("CACHE-ISOLATION",()->{
            DnsCache c=new DnsCache(2,4096,()->0L);byte[] q=query("example.test",1),a=answer(q);
            c.put(q,a);byte[] lookup=q.clone();lookup[0]^=1;a[a.length-1]^=1;q[13]^=1;
            byte[] hit=c.get(lookup);require(hit!=null&&hit[0]==lookup[0]&&hit[hit.length-1]==1);
            hit[hit.length-1]^=1;require(c.get(lookup)[hit.length-1]==1);
            return "Isolation des buffers et restauration de l’identifiant DNS";
        });
        r.check("CACHE-INVALIDATION",()->{
            DnsCache c=new DnsCache(2,4096,()->0L);byte[] q=query("example.test",1);
            c.put(q,answer(q));c.put(q,Dns.error(q,Dns.question(q),2));require(c.get(q)!=null);
            c.put(q,Dns.error(q,Dns.question(q),3));require(c.get(q)==null&&c.size()==0);
            return "SERVFAIL préserve le positif; NXDOMAIN l’invalide";
        });
        r.check("CACHE-BOUND",()->{
            DnsCache c=new DnsCache(2,4096,()->0L);byte[] a=query("a.example.test",1),b=query("b.example.test",1),d=query("c.example.test",1);
            c.put(a,answer(a));c.put(b,answer(b));require(c.get(a)!=null);c.put(d,answer(d));
            require(c.size()==2&&c.get(b)==null&&c.get(a)!=null&&c.get(d)!=null);
            DnsCache tiny=new DnsCache(2,1,()->0L);tiny.put(a,answer(a));require(tiny.size()==0);
            return "Éviction LRU et plafond d’octets estimés";
        });
        r.check("POLICY-RECHECK",()->{
            RuleRuntime policy=new RuleRuntime();NetworkDiagnostics stats=new NetworkDiagnostics();byte[] q=query("example.test",1);
            Resolver resolver=new Resolver(w->{policy.replaceBase(Collections.singleton("example.test"),Collections.emptySet(),false,()->{});return answer(w);},()->0L,()->policy.current().generation());
            byte[] a=DnsPolicy.resolveCurrent(q,policy::current,resolver,stats,0,()->0L);
            require((a[3]&15)==3&&stats.snapshot().rows[0][1]==1);
            return "Relecture des règles après résolution simulée";
        });
        r.check("TCP-EOF",()->{
            byte[] frame=TcpDnsFraming.encode(query("example.test",1));
            for(int cut:new int[]{1,frame.length-1}){
                TcpDnsFraming p=new TcpDnsFraming(65535);p.feed(frame,0,cut,x->{throw new AssertionError("partial frame");});
                boolean rejected=false;try{p.endOfStream();}catch(IOException e){rejected=true;}
                require(rejected&&!p.atBoundary());
            }
            TcpDnsFraming complete=new TcpDnsFraming(65535);complete.feed(frame,0,frame.length,x->{});complete.endOfStream();
            return "Préfixe et corps incomplets rejetés, fin complète acceptée";
        });
        r.check("TCP-PIPELINE-FRAME",()->{
            byte[] q=query("example.test",1),second=query("example.test",28),frame=TcpDnsFraming.encode(q),next=TcpDnsFraming.encode(second),pair=Arrays.copyOf(frame,frame.length+next.length);
            System.arraycopy(next,0,pair,frame.length,next.length);int[] n={0};TcpDnsFraming p=new TcpDnsFraming(65535);
            p.feed(pair,0,pair.length,x->{require(n[0]<2&&Arrays.equals(n[0]==0?q:second,x));n[0]++;});require(n[0]==2&&p.atBoundary());
            return "Deux messages concaténés décodés dans l’ordre";
        });
        if(Thread.currentThread().isInterrupted()){r.add("FILTER-LIVE",Scope.LIVE_SNAPSHOT,Status.SKIP,"Annulé");return;}
        int denied=0;for(String d:rules.deny)if(live.test(d))denied++;
        r.add("FILTER-LIVE",Scope.LIVE_SNAPSHOT,Status.INFO,denied+"/"+rules.deny.size()+" contrôles historiques bloqués par l’index courant; corpus et exceptions peuvent différer; ni mesure du trafic VPN ni taux de couverture");
    }
    // Fixed-size samples; no production cache, network, or live statistics.
    private static volatile int benchmarkSink;
    interface Operation { int run() throws Exception; }
    interface BenchmarkCheck { BenchmarkSample run() throws Exception; }
    static final class BenchmarkSample {
        final long p50; final String text;
        BenchmarkSample(long p50,String text){this.p50=p50;this.text=text;}
    }
    static String benchmark(int warmup,int count,Operation op)throws Exception{return benchmarkSample(warmup,count,op).text;}
    static BenchmarkSample benchmarkSample(int warmup,int count,Operation op)throws Exception{
        if(warmup<0||warmup>256||count<1||count>2048)throw new IllegalArgumentException("benchmark bounds");
        int sink=0;
        for(int i=0;i<warmup;i++){if(Thread.currentThread().isInterrupted())throw new InterruptedException();sink^=op.run();}
        long[] samples=new long[count];long total=0;
        for(int i=0;i<count;i++){
            if(Thread.currentThread().isInterrupted())throw new InterruptedException();
            long t=System.nanoTime();sink^=op.run();long n=Math.max(0,System.nanoTime()-t);samples[i]=n;total+=n;
        }
        benchmarkSink=sink;
        Arrays.sort(samples);
        return new BenchmarkSample(percentile(samples,50),"protocol=1 warmup="+warmup+" samples="+count+" total_ns="+total+" min_ns="+samples[0]+" p50_ns="+percentile(samples,50)+" p95_ns="+percentile(samples,95)+" p99_ns="+percentile(samples,99)+" max_ns="+samples[count-1]);
    }
    static long percentile(long[] sorted,int p){return sorted[(int)(((long)sorted.length*p+99)/100)-1];}
    static void benchmarks(Report r){
        FilterIndex index=new FilterIndex(Collections.singleton("ads.example.test"),Collections.singleton("safe.ads.example.test"));
        r.benchmarkMetric("BENCH-FILTER-BLOCK",()->benchmarkSample(256,2048,()->{require(index.blocked("sub.ads.example.test"));return 1;}));
        r.benchmarkMetric("BENCH-FILTER-ALLOW",()->benchmarkSample(256,2048,()->{require(!index.blocked("example.test"));return 0;}));
        r.benchmarkMetric("BENCH-FILTER-EXCEPTION",()->benchmarkSample(256,2048,()->{require(!index.blocked("safe.ads.example.test"));return 0;}));
        r.benchmarkMetric("BENCH-DNS-PARSE",()->{byte[] q=query("example.test",1);return benchmarkSample(256,2048,()->{Dns.Question x=Dns.question(q);require(x!=null);return x.name.length();});});
        r.benchmarkMetric("BENCH-CACHE-HIT",()->{byte[] q=query("example.test",1);DnsCache c=new DnsCache(2,4096,()->0L);c.put(q,answer(q));return benchmarkSample(256,2048,()->{byte[] a=c.get(q);require(a!=null);return a.length;});});
        r.benchmarkMetric("BENCH-CACHE-MISS",()->{byte[] q=query("example.test",1);DnsCache c=new DnsCache(2,4096,()->0L);return benchmarkSample(256,2048,()->{require(c.get(q)==null);return 0;});});
        r.benchmarkMetric("BENCH-INDEX-BUILD",()->{Set<String> domains=new HashSet<>();for(int i=0;i<512;i++)domains.add("d"+i+".example.test");return benchmarkSample(4,32,()->{FilterIndex x=new FilterIndex(domains,Collections.emptySet());require(x.denyCount()==512);return x.denyCount();});});
        for(int f:new int[]{4,6})r.benchmarkMetric("BENCH-UDP-IP"+f,()->{byte[] p=packet(f,query("example.test",1));return benchmarkSample(256,2048,()->{Packet x=Packet.parse(p,p.length);require(x!=null);return x.query.length;});});
        r.benchmarkMetric("BENCH-TCP-FRAME",()->{byte[] frame=TcpDnsFraming.encode(query("example.test",1));return benchmarkSample(256,2048,()->{TcpDnsFraming p=new TcpDnsFraming(65535);int[] n={0};p.feed(frame,0,frame.length,x->n[0]=x.length);require(n[0]>0&&p.atBoundary());return n[0];});});
    }
    static void network(Report r,Resolver.Upstream upstream,LongSupplier clock,boolean consent){
        for(int type:new int[]{1,28}){
            String id="DOH-"+type;
            if(!consent){r.add(id,Scope.NETWORK_OUTSIDE_TUNNEL,Status.SKIP,"Test externe non demandé");continue;}
            r.check(id,Scope.NETWORK_OUTSIDE_TUNNEL,()->{byte[] q=query("example.com",type);long t=clock.getAsLong();byte[] a=upstream.resolve(q);require(Dns.validResponse(q,a)&&(a[3]&15)==0&&Dns.u16(a,6)>0);return "example.com, réponse valide, "+(clock.getAsLong()-t)+" ms; hors tunnel";});
        }
    }
}
