package fr.bloquepub.app;
import java.io.*;
import java.net.*;
import java.util.function.LongSupplier;
import javax.net.ssl.HttpsURLConnection;

final class Net {
    static HttpsURLConnection open(String url) throws IOException {
        URL endpoint=new URL(url);
        if(!secureEndpoint(endpoint))throw new IOException("URL HTTPS non autorisée");
        HttpsURLConnection c=(HttpsURLConnection)endpoint.openConnection();
        c.setConnectTimeout(5000);c.setReadTimeout(7000);c.setInstanceFollowRedirects(false);c.setRequestProperty("User-Agent","Pepouz");c.setRequestProperty("Accept-Encoding","identity");return c;
    }
    static boolean secureEndpoint(URL u){return "https".equals(u.getProtocol())&&!u.getHost().isEmpty()&&u.getUserInfo()==null&&(u.getPort()==-1||u.getPort()==443)&&u.getRef()==null;}
    static boolean releaseRedirect(URL u){String h=u.getHost();return secureEndpoint(u)&&(h.equalsIgnoreCase("github.com")||h.equalsIgnoreCase("release-assets.githubusercontent.com")||h.equalsIgnoreCase("objects.githubusercontent.com"));}
    // Do not accept malformed Age as an implicit zero.
    static boolean freshAge(String value){
        if(value==null)return true;
        if(value.isEmpty())return false;
        for(int i=0;i<value.length();i++)if(value.charAt(i)!='0')return false;
        return true;
    }
    // A monotonic cooperative budget, not a hard cancellation of platform I/O.
    private static final int DNS_TOTAL_MS=8000, DNS_ATTEMPT_MS=4000;
    static final class Budget {
        private final LongSupplier clock;
        private final long start, limit;
        Budget(int millis){this(millis,System::nanoTime);}
        Budget(int millis,LongSupplier clock){
            if(millis<=0)throw new IllegalArgumentException("Budget invalide");
            this.clock=clock;start=clock.getAsLong();limit=millis*1_000_000L;
        }
        private Budget(LongSupplier clock,long start,long limit){this.clock=clock;this.start=start;this.limit=limit;}
        private long remaining(long now)throws IOException{
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            long left=limit-(now-start);
            if(left<=0)throw new SocketTimeoutException("Budget HTTPS épuisé");
            return left;
        }
        Budget attempt(int millis)throws IOException{
            if(millis<=0)throw new IllegalArgumentException("Budget invalide");
            long now=clock.getAsLong();
            return new Budget(clock,now,Math.min(remaining(now),millis*1_000_000L));
        }
        int timeout(int cap)throws IOException{
            long left=remaining(clock.getAsLong());
            return (int)Math.min(cap,(left+999_999L)/1_000_000L);
        }
        void check()throws IOException{timeout(Integer.MAX_VALUE);}
        void configure(HttpsURLConnection c,int connect,int read)throws IOException{
            c.setConnectTimeout(timeout(connect));c.setReadTimeout(timeout(read));
        }
    }
    // Do not mistake a syntactically valid prefix for a complete HTTP entity.
    static InputStream checkedBody(InputStream in,long length,Budget budget){
        if(length < -1)throw new IllegalArgumentException("Longueur invalide");
        return new InputStream(){
            private long count;
            private void accept(int n)throws IOException{
                budget.check();
                if(n==-1){if(length>=0&&count!=length)throw new EOFException("Corps HTTPS tronqué");return;}
                if(n<=0)throw new IOException("Lecture sans progression");
                if(length>=0&&n>length-count)throw new IOException("Longueur HTTPS dépassée");
                count+=n;
            }
            @Override public int read()throws IOException{budget.check();int n=in.read();if(n < -1 || n > 255)throw new IOException("Lecture invalide");accept(n==-1?-1:1);return n;}
            @Override public int read(byte[] b,int off,int len)throws IOException{
                if(off<0||len<0||off>b.length-len)throw new IndexOutOfBoundsException();
                if(len==0)return 0;budget.check();int n=in.read(b,off,len);
                if(n>len)throw new IOException("Lecture invalide");accept(n);return n;
            }
            @Override public void close()throws IOException{in.close();}
        };
    }
    static InputStream body(HttpsURLConnection c,Budget budget,int max)throws IOException{
        budget.check();
        String encoding=c.getHeaderField("Content-Encoding");
        if(encoding!=null&&!encoding.trim().equalsIgnoreCase("identity"))throw new IOException("Encodage HTTPS inattendu");
        String declared=c.getHeaderField("Content-Length");long length=-1;
        if(declared!=null){
            try{if(!declared.matches("[0-9]{1,19}"))throw new NumberFormatException();length=Long.parseLong(declared);}
            catch(NumberFormatException e){throw new IOException("Longueur HTTPS invalide",e);}
        }
        if(length>max)throw new IOException("Limite de taille");
        c.setReadTimeout(budget.timeout(c.getReadTimeout()>0?c.getReadTimeout():7000));
        return checkedBody(c.getInputStream(),length,budget);
    }
    /** Read a declared bounded entity directly into its final array.
     * Retain the checked stream's EOF and budget checks; unknown lengths use
     * the existing bounded streaming path. */
    static byte[] readKnownBody(InputStream in,int length,int max)throws IOException{
        try(InputStream stream=in){
            if(length<0||length>max)throw new IOException("Longueur HTTPS invalide");
            byte[] result=new byte[length];
            int offset=0;
            while(offset<length){
                if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                int requested=Math.min(8192,length-offset);
                int n=stream.read(result,offset,requested);
                if(n<=0||n>requested)throw new IOException("Corps HTTPS tronqué ou invalide");
                offset+=n;
            }
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            int end=stream.read();
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            if(end!=-1)throw new IOException("Longueur HTTPS dépassée");
            return result;
        }
    }
    static byte[] read(InputStream in,int max)throws IOException{
        return read(in,max,8192);
    }
    private static byte[] read(InputStream in,int max,int chunk)throws IOException{
        try(InputStream s=in;ByteArrayOutputStream out=new ByteArrayOutputStream()){copy(s,out,max,chunk);return out.toByteArray();}
    }
    static void copy(InputStream in,OutputStream out,int max)throws IOException{
        copy(in,out,max,8192);
    }
    private static void copy(InputStream in,OutputStream out,int max,int chunk)throws IOException{
        if(max<0)throw new IllegalArgumentException("Limite négative");
        byte[] b=new byte[(int)Math.min((long)chunk,(long)max+1)];int total=0;
        while(true){
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            int requested=(int)Math.min(b.length,(long)max-total+1);
            int n=in.read(b,0,requested);
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            if(n==-1)return;
            // A broken stream must not spin forever or bypass the byte budget.
            if(n<=0||n>requested)throw new IOException("Lecture sans progression ou invalide");
            if(n>max-total)throw new IOException("Limite de taille");
            total+=n;out.write(b,0,n);
        }
    }
    /** Fixed routes: never cross from a protective profile to a standard one.
     * Candidate route is NOT wired into Android until provider qualification,
     * exception semantics and profile-scoped cache/health are complete. */
    enum DnsProfile {
        STANDARD("https://cloudflare-dns.com/dns-query","https://dns.google/dns-query"),
        PROTECTIVE_CANDIDATE("https://security.cloudflare-dns.com/dns-query","https://doh.cleanbrowsing.org/doh/security-filter/"),
        PROTECTIVE_QUAD9_CANDIDATE("https://security.cloudflare-dns.com/dns-query","tls://dns.quad9.net:853"),
        PROTECTIVE_CONTROLD_CANDIDATE("https://security.cloudflare-dns.com/dns-query","https://freedns.controld.com/p1");
        private final String primary, secondary;
        DnsProfile(String primary,String secondary){this.primary=primary;this.secondary=secondary;}
    }
    interface DnsExchange {byte[] exchange(String url,byte[] query,Budget budget)throws IOException;}
    static byte[] resolve(byte[] q)throws IOException{
        return resolveProfile(q,DnsProfile.STANDARD,new Budget(DNS_TOTAL_MS),Net::exchangeDns);
    }
    /** Remembers that the first service is down, so that each new name does not wait for it again.
     * Only a query that the second service did answer counts: a phone without network accuses nobody. */
    static final class RouteHealth {
        static final int MISSES=2;static final long REST_NANOS=30_000_000_000L;
        private final LongSupplier clock;private int misses;private long since;
        RouteHealth(LongSupplier clock){this.clock=clock;}
        /** After the rest, exactly one query tries the first service again; the others keep the second. */
        synchronized boolean secondFirst(){
            if(misses<MISSES)return false;
            long now=clock.getAsLong();
            if(now-since<REST_NANOS)return true;
            since=now;return false;
        }
        synchronized void firstAnswered(){misses=0;}
        synchronized void firstMissed(){misses=Math.min(MISSES,misses+1);since=clock.getAsLong();}
        synchronized void reset(){misses=0;}
    }
    /** One fixed profile with its own memory, forgotten whenever the network changes. */
    private static final class Route implements Resolver.Upstream {
        private final DnsProfile profile;private final DnsExchange exchange;private final RouteHealth health=new RouteHealth(System::nanoTime);
        Route(DnsProfile profile,DnsExchange exchange){this.profile=profile;this.exchange=java.util.Objects.requireNonNull(exchange);}
        @Override public byte[] resolve(byte[] q)throws IOException{return resolveProfile(q,profile,new Budget(DNS_TOTAL_MS),exchange,health);}
        @Override public void networkChanged(){health.reset();}
    }
    static Resolver.Upstream standardUpstream(){return new Route(DnsProfile.STANDARD,Net::exchangeDns);}
    /** Fixed resolver construction for an admitted protective route. No automatic
     * downgrade to STANDARD if qualification or exception semantics are missing.
     * Admission is evaluated before constructing the profile-scoped Resolver. */
    static Resolver.Upstream protectiveUpstream(H4Admission.Outcome admission) throws IOException {
        return protectiveUpstream(admission,Net::exchangeDns);
    }
    static Resolver.Upstream protectiveUpstream(H4Admission.Outcome admission,DnsExchange exchange) throws IOException {
        return protectiveUpstream(admission,DnsProfile.PROTECTIVE_CANDIDATE,exchange);
    }
    static Resolver.Upstream protectiveUpstream(H4Admission.Outcome admission,DnsProfile profile,DnsExchange exchange) throws IOException {
        if(admission!=H4Admission.Outcome.ELIGIBLE_FOR_REVIEW ||
           (profile!=DnsProfile.PROTECTIVE_CANDIDATE && profile!=DnsProfile.PROTECTIVE_QUAD9_CANDIDATE))
            throw new IOException("Profil de sécurité non qualifié");
        return new Route(profile,exchange);
    }
    /** Testable failover; no per-query parallel transmission, no plaintext fallback.
     * A valid DNS refusal/negative from a protective provider may be a policy decision.
     * Do not try another provider on any valid DNS response in that profile. */
    static byte[] resolveProfile(byte[] q,DnsProfile profile,Budget budget,DnsExchange exchange)throws IOException{
        return resolveProfile(q,profile,budget,exchange,null);
    }
    static byte[] resolveProfile(byte[] q,DnsProfile profile,Budget budget,DnsExchange exchange,RouteHealth health)throws IOException{
        Dns.Question question=Dns.question(q);
        if(question==null)throw new IOException("Requête DNS invalide");
        IOException last=null;byte[] dnsFailure=null;
        boolean swapped=health!=null&&health.secondFirst(),missed=false;
        for(int i=0;i<2;i++){
            boolean first=(i==0)!=swapped;
            budget.check();
            try{
                // Each endpoint gets a capped slice of the same monotonic deadline.
                // A slow primary must not consume the entire failover window.
                Budget attempt=budget.attempt(DNS_ATTEMPT_MS);
                byte[] r=exchange.exchange(first?profile.primary:profile.secondary,q,attempt);
                // An already received valid DNS answer within the overall budget
                // must not be discarded solely for a late endpoint slice: in a
                // protective profile it may be a deliberate policy refusal.
                budget.check();
                if(!Dns.validResponse(q,r,question))throw new IOException("Réponse DNS invalide");
                if(health!=null){if(first)health.firstAnswered();else if(missed)health.firstMissed();}
                if(profile==DnsProfile.STANDARD&&((r[3]&15)==2||(r[3]&15)==5)){dnsFailure=r;continue;}
                return r;
            }catch(IOException e){
                if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                // SocketTimeoutException is a retryable transport failure, unlike cancellation.
                if(e instanceof InterruptedIOException && !(e instanceof SocketTimeoutException))throw e;
                if(first)missed=true;
                last=e;
            }
        }
        budget.check();
        if(dnsFailure!=null)return dnsFailure;
        throw last==null?new IOException("Résolveurs indisponibles"):last;
    }
    /** Host qualification only: test one fixed endpoint without masking it with failover.
     * Not wired into Android and never accepts a caller-supplied URL. */
    static byte[] probeEndpoint(byte[] q,DnsProfile profile,boolean secondary,Budget budget,DnsExchange exchange)throws IOException{
        Dns.Question question=Dns.question(q);
        if(question==null||profile==null)throw new IOException("Requête ou profil DNS invalide");
        budget.check();
        byte[] response=exchange.exchange(secondary?profile.secondary:profile.primary,q,budget);
        budget.check();
        if(!Dns.validResponse(q,response,question))throw new IOException("Réponse DNS invalide");
        return response;
    }
    static byte[] probeEndpoint(byte[] q,DnsProfile profile,boolean secondary)throws IOException{
        return probeEndpoint(q,profile,secondary,new Budget(12000),Net::exchangeDns);
    }
    /** Explicit test campaign only. Fixed public demonstration names, no user traffic,
     * no automatic retries, no route changes. Outside TUN because owner UID is excluded.
     * A negative answer alone is never evidence of provider filtering. */
    static String protectiveAudit(DnsExchange exchange){
        StringBuilder report=new StringBuilder("CYBERPROTECTION DISTANTE — tests explicites hors tunnel\n");
        for(boolean backup:new boolean[]{false,true}){
            String provider=backup?"CleanBrowsing Security":"Cloudflare Security";
            long start=System.nanoTime();
            try{
                byte[] benign=auditQuery("example.com");
                byte[] witness=auditQuery(backup?"sub19.blocked-site-hole-cert.pl":"malware.testcategory.com");
                byte[] good=probeEndpoint(benign,DnsProfile.PROTECTIVE_CANDIDATE,backup,new Budget(DNS_ATTEMPT_MS),exchange);
                byte[] blocked=probeEndpoint(witness,DnsProfile.PROTECTIVE_CANDIDATE,backup,new Budget(DNS_ATTEMPT_MS),exchange);
                byte[] control=probeEndpoint(witness,DnsProfile.STANDARD,false,new Budget(DNS_ATTEMPT_MS),exchange);
                boolean differential=backup?(blocked[3]&15)==3&&Dns.u16(blocked,6)==0&&(blocked[2]&2)==0:
                    hasAuditAddress(witness,blocked,true);
                boolean pass=hasAuditAddress(benign,good,false)&&differential&&hasAuditAddress(witness,control,false);
                report.append(provider).append(pass?" : PASS différentiel de filtrage":" : NON CONCLUANT (témoin ou réponse non conforme)");
            }catch(IOException|RuntimeException e){
                report.append(provider).append(" : NON CONCLUANT (transport ou réponse invalide)");
            }
            report.append(" ; durée ms=").append((System.nanoTime()-start)/1000000).append('\n');
            if(Thread.currentThread().isInterrupted())break;
        }
        return report.append("Portée : démonstrations A fixes, fournisseurs interrogés séparément ; aucune preuve de passage TUN, de disponibilité permanente ou de protection générale.\n").toString();
    }
    private static byte[] auditQuery(String name)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        out.write(new byte[]{12,34,1,0,0,1,0,0,0,0,0,0});
        for(String label:name.split("\\.")){
            byte[] ascii=label.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            out.write(ascii.length);out.write(ascii);
        }
        out.write(new byte[]{0,0,1,0,1});return out.toByteArray();
    }
    private static boolean hasAuditAddress(byte[] q,byte[] r,boolean zero){
        if(!Dns.validResponse(q,r)||(r[3]&15)!=0||(r[2]&2)!=0)return false;
        int n=Dns.u16(r,6);
        int pos=Dns.question(q).end;
        if(zero&&(n!=1||r.length<pos+16||(r[pos]&255)!=192||(r[pos+1]&255)!=12))return false;
        for(int i=0;i<n;i++){
            pos=Dns.skipWireName(r,pos);
            if(pos<0||pos+10>r.length)return false;
            int type=Dns.u16(r,pos),cls=Dns.u16(r,pos+2),len=Dns.u16(r,pos+8);
            pos+=10;if(pos+len>r.length)return false;
            if(type==1&&cls==1&&len==4){
                boolean allZero=true;
                for(int j=0;j<4;j++)allZero&=r[pos+j]==0;
                if(zero==allZero)return true;
            }
            pos+=len;
        }
        return false;
    }
    // Fixed Quad9 candidate only: authenticated DNS-over-TLS, no plaintext fallback.
    // The VPN owner UID already bypasses its own tunnel, as for the HTTPS transport.
    private static byte[] exchangeQuad9Tls(byte[] q,Budget budget)throws IOException{
        if(q.length<12||q.length>65535)throw new IOException("Invalid DNS length");
        final String host="dns.quad9.net";
        javax.net.ssl.SSLSocketFactory factory=(javax.net.ssl.SSLSocketFactory)javax.net.ssl.SSLSocketFactory.getDefault();
        try(Socket raw=new Socket()){
            raw.connect(new InetSocketAddress(host,853),budget.timeout(3000));
            raw.setSoTimeout(budget.timeout(4000));
            try(javax.net.ssl.SSLSocket tls=(javax.net.ssl.SSLSocket)factory.createSocket(raw,host,853,true)){
                javax.net.ssl.SSLParameters params=tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                params.setServerNames(java.util.Collections.singletonList(new javax.net.ssl.SNIHostName(host)));
                tls.setSSLParameters(params);
                java.util.List<String> protocols=new java.util.ArrayList<>();
                for(String protocol:tls.getSupportedProtocols())
                    if("TLSv1.2".equals(protocol)||"TLSv1.3".equals(protocol))protocols.add(protocol);
                if(protocols.isEmpty())throw new IOException("Modern TLS unavailable");
                tls.setEnabledProtocols(protocols.toArray(new String[0]));
                tls.setSoTimeout(budget.timeout(4000));
                tls.startHandshake();
                budget.check();
                DataOutputStream out=new DataOutputStream(tls.getOutputStream());
                out.writeShort(q.length);out.write(q);out.flush();
                DataInputStream in=new DataInputStream(tls.getInputStream());
                tls.setSoTimeout(budget.timeout(4000));
                int size=in.readUnsignedShort();
                if(size<12)throw new IOException("Invalid DNS length");
                byte[] result=new byte[size];
                int offset=0;
                while(offset<size){
                    tls.setSoTimeout(budget.timeout(4000));
                    int n=in.read(result,offset,size-offset);
                    if(n<=0)throw new EOFException("Incomplete DNS response");
                    offset+=n;budget.check();
                }
                return result;
            }
        }
    }
    // Equivalent to splitting at the first semicolon and trimming ASCII whitespace,
    // without regex/split arrays or substrings on the per-query HTTPS path.
    static boolean dnsMime(String value){
        if(value==null)return false;
        int from=0,end=value.indexOf(';');if(end<0)end=value.length();
        while(from<end&&value.charAt(from)<=32)from++;
        while(end>from&&value.charAt(end-1)<=32)end--;
        String expected="application/dns-message";
        return end-from==expected.length()&&value.regionMatches(true,from,expected,0,expected.length());
    }
    static byte[] exchangeDns(String url,byte[] q,Budget budget)throws IOException{
        if("tls://dns.quad9.net:853".equals(url))return exchangeQuad9Tls(q,budget);
        HttpsURLConnection c=null;
        try{
            budget.check();c=open(url);budget.configure(c,3000,4000);c.setUseCaches(false);
            c.setRequestProperty("Cache-Control","no-cache, no-store");c.setRequestMethod("POST");c.setDoOutput(true);
            c.setRequestProperty("Content-Type","application/dns-message");c.setRequestProperty("Accept","application/dns-message");c.setFixedLengthStreamingMode(q.length);
            try(OutputStream o=c.getOutputStream()){o.write(q);}
            budget.check();c.setReadTimeout(budget.timeout(4000));int status=c.getResponseCode();if(status!=200)throw new HttpStatusException(status);budget.check();
            if(!dnsMime(c.getContentType()))throw new IOException("Type DNS invalide");
            // Most DNS answers are small. Preserve the full 65535-byte bound,
            // but avoid an 8 KiB scratch allocation for every exchange.
            InputStream entity=body(c,budget,65535);
            long declared=c.getContentLengthLong();
            byte[] r=declared>=0&&declared<=65535?readKnownBody(entity,(int)declared,65535):read(entity,65535,1024);
            if(!freshAge(c.getHeaderField("Age")))throw new IOException("Réponse HTTP vieillie non acceptée");
            return r;
        }finally{if(c!=null)c.disconnect();}
    }
    static final class HttpStatusException extends IOException {
        final int status;
        HttpStatusException(int status){super("HTTP "+status);this.status=status;}
    }
    static HttpsURLConnection get(String url,boolean redirect,Budget budget)throws IOException{
        for(int i=0;i<5;i++){budget.check();HttpsURLConnection c=open(url);int code;String next;try{budget.configure(c,5000,7000);c.setUseCaches(false);c.setRequestProperty("Cache-Control","no-cache, no-store");code=c.getResponseCode();budget.check();if(code==200)return c;next=c.getHeaderField("Location");}catch(IOException|RuntimeException e){c.disconnect();throw e;}c.disconnect();
            if(!redirect||code<300||code>=400||next==null)throw new HttpStatusException(code);
            URL u=new URL(next);if(!releaseRedirect(u))throw new IOException("Redirection refusée");url=next;
        }throw new IOException("Redirections excessives");
    }
}
