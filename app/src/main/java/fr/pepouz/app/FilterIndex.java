package fr.pepouz.app;
import java.util.*;
import java.io.InterruptedIOException;
/** Exact immutable suffix index: sorted packed characters and offsets, no per-rule objects retained. */
final class FilterIndex {
    private final Packed deny,allow,exactDeny;
    private final Packed securityDeny,securityAllow;
    enum Decision { ALLOW, ADVERTISING, SECURITY }
    FilterIndex(Set<String>d,Set<String>a){this(d,a,Collections.emptySet(),false);}
    private FilterIndex(Set<String>d,Set<String>a,Set<String> exact,boolean cancellable){
        checkpoint(cancellable);allow=new Packed(a,null,cancellable);deny=new Packed(d,allow,cancellable);exactDeny=exact.isEmpty()?EMPTY:new Packed(exact,allow,cancellable,false);securityDeny=null;securityAllow=null;checkpoint(cancellable);
    }
    /** Only staging opts into cancellation; historical synchronous callers are unchanged. */
    static FilterIndex interruptible(Set<String>d,Set<String>a)throws InterruptedIOException{
        try{return new FilterIndex(d,a,Collections.emptySet(),true);}catch(BuildInterrupted e){throw new InterruptedIOException("Index construction interrupted");}
    }
    /** Candidate API: explicit exact names, not enabled by legacy or signed parsers. */
    static FilterIndex withExactAdvertising(Set<String> suffixes,Set<String> exceptions,Set<String> exact)throws InterruptedIOException{
        try{return new FilterIndex(suffixes,exceptions,exact,true);}catch(BuildInterrupted e){throw new InterruptedIOException("Index construction interrupted");}
    }
    /** Share the immutable advertising index; only pack the independently authorized security layer. */
    private FilterIndex(FilterIndex advertising,Set<String> security,Set<String> exceptions){
        if(advertising.securityDeny!=null)throw new IllegalArgumentException("Expected advertising baseline");
        checkpoint(true);deny=advertising.deny;allow=advertising.allow;exactDeny=advertising.exactDeny;
        securityAllow=new Packed(exceptions,null,true);securityDeny=new Packed(security,securityAllow,true);
        checkpoint(true);
    }
    static FilterIndex withSecurity(FilterIndex advertising,Set<String> security,Set<String> exceptions)throws InterruptedIOException{
        try{return new FilterIndex(advertising,security,exceptions);}catch(BuildInterrupted e){throw new InterruptedIOException("Index construction interrupted");}
    }
    // Empty packed sets are immutable and shared. No sorting or copying on layer removal.
    private static final Packed EMPTY = new Packed(Collections.emptySet(),null,false);
    private FilterIndex(Packed deny,Packed allow,Packed exactDeny,Packed securityDeny,Packed securityAllow){
        this.deny=deny;this.allow=allow;this.exactDeny=exactDeny;this.securityDeny=securityDeny;this.securityAllow=securityAllow;
    }
    /** Replace only advertising with an already built baseline, retaining security and its exceptions. */
    FilterIndex replaceAdvertising(FilterIndex advertising){
        Objects.requireNonNull(advertising);
        if(advertising.securityDeny!=null)throw new IllegalArgumentException("Expected advertising baseline");
        if(deny==advertising.deny&&allow==advertising.allow&&exactDeny==advertising.exactDeny)return this;
        return new FilterIndex(advertising.deny,advertising.allow,advertising.exactDeny,securityDeny,securityAllow);
    }
    /** Remove advertising independently, without rebuilding the security index. */
    FilterIndex withoutAdvertising(){
        if(deny==EMPTY&&allow==EMPTY&&exactDeny==EMPTY)return this;
        return new FilterIndex(EMPTY,EMPTY,EMPTY,securityDeny,securityAllow);
    }
    /** Remove security independently, without rebuilding the advertising index. */
    FilterIndex withoutSecurity(){
        if(securityDeny==null)return this;
        return new FilterIndex(deny,allow,exactDeny,null,null);
    }
    private static final class BuildInterrupted extends RuntimeException {}
    private static void checkpoint(boolean enabled){if(enabled&&Thread.currentThread().isInterrupted())throw new BuildInterrupted();}
    // A suffix cannot occur in the source if no rule has its length.
    // Only materialize plausible suffixes; retain exact HashSet membership checks.
    private static boolean hasParent(String n,Set<String> source,BitSet lengths){
        for(int dot=n.indexOf('.');dot>=0;dot=n.indexOf('.',dot+1)){
            int from=dot+1;
            if(lengths.get(n.length()-from)&&source.contains(n.substring(from)))return true;
        }
        return false;
    }
    /** Security wins on an overlap. An exception affects its own layer only. */
    Decision decision(String name){
        if(name==null||name.length()>254)return Decision.ALLOW;
        String n=name.toLowerCase(Locale.ROOT);int end=n.length();if(n.endsWith("."))end--;
        if(securityDeny!=null&&!securityAllow.suffix(n,end)&&securityDeny.suffix(n,end))return Decision.SECURITY;
        return !allow.suffix(n,end)&&(deny.suffix(n,end)||exactDeny.size()!=0&&exactDeny.contains(n,0,end))?Decision.ADVERTISING:Decision.ALLOW;
    }
    boolean blocked(String name){return decision(name)!=Decision.ALLOW;}
    /** Applied security exceptions only, without exposing their names. */
    boolean hasSecurityExceptions(){return securityAllow!=null&&securityAllow.size()!=0;}
    // Counts describe packed entries per layer, not distinct domains across both layers.
    int denyCount(){return deny.size()+exactDeny.size()+(securityDeny==null?0:securityDeny.size());}
    int allowCount(){return allow.size()+(securityAllow==null?0:securityAllow.size());}
    long payloadBytes(){return deny.payloadBytes()+allow.payloadBytes()+(exactDeny==EMPTY?0:exactDeny.payloadBytes())+(securityDeny==null?0:securityDeny.payloadBytes()+securityAllow.payloadBytes());}
    /** Bounded structural sample, not a cryptographic integrity check. */
    boolean auditSample(){return deny.auditSample()&&allow.auditSample()&&exactDeny.auditSample()&&(securityDeny==null||securityDeny.auditSample()&&securityAllow.auditSample());}
    private static final class Packed {
        final byte[] ascii;final char[] wide;final int[] offsets;
        final int minLength,maxLength;
        Packed(Set<String> source,Packed exceptions,boolean cancellable){this(source,exceptions,cancellable,true);}
        Packed(Set<String> source,Packed exceptions,boolean cancellable,boolean compressSuffixes){
            // Collect the retained references directly: no second hash table or nodes.
            BitSet lengths=new BitSet(254);
            for(String n:source){checkpoint(cancellable);lengths.set(n.length());}
            String[] sorted=new String[source.size()];int count=0;
            for(String n:source){
                checkpoint(cancellable);
                if(exceptions!=null&&exceptions.suffix(n,n.length()))continue;
                if(!compressSuffixes||!hasParent(n,source,lengths))sorted[count++]=n;
            }
            checkpoint(cancellable);
            if(cancellable)Arrays.sort(sorted,0,count,(left,right)->{checkpoint(true);return left.compareTo(right);});
            else Arrays.sort(sorted,0,count);
            checkpoint(cancellable);offsets=new int[count+1];boolean narrow=true;int total=0,min=Integer.MAX_VALUE,max=0;
            for(int i=0;i<count;i++){checkpoint(cancellable);String s=sorted[i];offsets[i]=total;min=Math.min(min,s.length());max=Math.max(max,s.length());total=Math.addExact(total,s.length());for(int j=0;j<s.length();j++)if(s.charAt(j)>127)narrow=false;}
            minLength=min;maxLength=max;offsets[count]=total;ascii=narrow?new byte[total]:null;wide=narrow?null:new char[total];int at=0;
            for(int i=0;i<count;i++){checkpoint(cancellable);String s=sorted[i];for(int j=0;j<s.length();j++){char c=s.charAt(j);if(narrow)ascii[at++]=(byte)c;else wide[at++]=c;}}
        }
        boolean auditSample(){
            if((ascii==null)==(wide==null)||offsets.length==0)return false;
            int length=ascii!=null?ascii.length:wide.length;
            if(offsets[0]!=0||offsets[offsets.length-1]!=length)return false;
            int count=size(), samples=Math.min(count,64);
            for(int i=0;i<samples;i++){
                int row=samples==1?0:(int)((long)i*(count-1)/(samples-1));
                int a=offsets[row],b=offsets[row+1];
                if(a<0||b>length||b<=a||b-a>253)return false;
                if(row>0){
                    int prev=offsets[row-1];
                    if(prev<0||prev>=a||a-prev>253)return false;
                    int n=Math.min(a-prev,b-a),j=0;
                    while(j<n&&at(prev+j)==at(a+j))j++;
                    if(j==n?a-prev>=b-a:at(prev+j)>=at(a+j))return false;
                }
            }
            return true;
        }
        private int at(int i){return ascii!=null?ascii[i]&255:wide[i];}
        int size(){return offsets.length-1;}
        long payloadBytes(){return 4L*offsets.length+(ascii!=null?ascii.length:2L*wide.length);}
        int compare(String q,int from,int end,int row){int a=offsets[row],len=offsets[row+1]-a,n=Math.min(len,end-from);for(int i=0;i<n;i++){int c=ascii!=null?ascii[a+i]&255:wide[a+i];int diff=c-q.charAt(from+i);if(diff!=0)return diff;}return len-(end-from);}
        boolean contains(String q,int from,int end){int len=end-from;if(len<minLength||len>maxLength)return false;int lo=0,hi=size()-1;while(lo<=hi){int mid=(lo+hi)>>>1,c=compare(q,from,end,mid);if(c==0)return true;if(c<0)lo=mid+1;else hi=mid-1;}return false;}
        boolean suffix(String q,int end){if(offsets.length==1)return false;for(int from=0;;){if(end-from<minLength)return false;if(contains(q,from,end))return true;int dot=q.indexOf('.',from);if(dot<0||dot>=end)return false;from=dot+1;}}
    }
}
