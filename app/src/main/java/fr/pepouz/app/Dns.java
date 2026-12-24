package fr.pepouz.app;
import java.util.*;


/** Small, strict DNS wire parser; only standard single-question requests. */
public final class Dns {
    public static int u16(byte[] b,int p){return ((b[p]&255)<<8)|(b[p+1]&255);}
    public static void put(byte[] b,int p,int v){b[p]=(byte)(v>>8);b[p+1]=(byte)v;}
    public static final class Question {
        public final String name; public final int end;
        private final byte[] wire;
        private Question(String n,int e,byte[] wire){name=n;end=e;this.wire=wire;}
        // Internal callers can reuse the proof only for the same exclusively owned bytes.
        boolean matches(byte[] bytes){return wire==bytes;}
    }
    public static Question question(byte[] b){
        if(b==null||b.length<17||b.length>65535||u16(b,4)!=1||(b[2]&0xF8)!=0) return null;
        Question q=parseName(b);
        // Validate the declared sections too: EDNS is allowed, but truncated
        // records and unannounced trailing bytes are never sent upstream.
        return q!=null&&validRecordEnvelope(b,q.end)?q:null;
    }
    // Wire names accept printable ASCII only; fold during decoding, not in a second String.
    private static char asciiLower(int c){return (char)(c>='A'&&c<='Z'?c+32:c);}
    private static Question parseName(byte[] b){
        if(b==null||b.length<17||u16(b,4)!=1)return null;
        StringBuilder n=new StringBuilder();
        int end=scanQuestion(b,n);
        return end<0?null:new Question(n.toString(),end,b);
    }
    // Shared wire validation; a cache miss needs only the end, not a decoded name.
    static int scanQuestion(byte[] b,StringBuilder n){
        if(b==null||b.length<17||u16(b,4)!=1)return -1;
        int p=12, length=0;
        while(p<b.length){int len=b[p++]&255;
            if(len==0)return p+4<=b.length?p+4:-1;
            int separator=length>0?1:0;
            if(len>63||p+len>b.length||length+separator+len>253)return -1;
            if(n!=null&&separator!=0)n.append('.');
            for(int i=0;i<len;i++){int c=b[p++]&255;if(c<=32||c>=127||c=='.')return -1;if(n!=null)n.append(asciiLower(c));}
            length+=separator+len;
        }return -1;
    }
    public static byte[] error(byte[] b,Question q,int code){
        byte[] r=Arrays.copyOf(b,q.end);r[2]=(byte)(0x80|(b[2]&1));r[3]=(byte)(0x80|code);for(int i=6;i<12;i++)r[i]=0;return r;
    }
    /** How long Android may remember a local refusal. Short: a site the user has just allowed must open at once. */
    static final int DENIED_SECONDS=10;
    /** "This name does not exist", with the record that lets the phone remember it (RFC 2308). Without it, Android
     * keeps nothing and an application that insists wakes the filter up at each attempt. */
    static byte[] denied(byte[] b,Question q){
        byte[] head=error(b,q,3);int p=head.length;byte[] r=Arrays.copyOf(head,p+34);put(r,8,1);
        r[p]=(byte)0xc0;r[p+1]=12;put(r,p+2,6);put(r,p+4,1);put(r,p+8,DENIED_SECONDS);put(r,p+10,22);
        // Root as server and contact, then serial, refresh, retry, expire and minimum.
        put(r,p+16,1);put(r,p+20,DENIED_SECONDS);put(r,p+24,DENIED_SECONDS);put(r,p+28,DENIED_SECONDS);put(r,p+32,DENIED_SECONDS);
        return r;
    }
    public static boolean validResponse(byte[] q,byte[] r){
        return validResponse(q,r,question(q));
    }
    static boolean validResponse(byte[] q,byte[] r,Question a){
        if(a==null||r==null||r.length<17||r.length>65535||u16(r,4)!=1
                ||u16(q,0)!=u16(r,0)||(r[2]&0x80)==0||(r[2]&0x78)!=0)return false;
        // A byte-identical copy of a validated question needs no second name,
        // StringBuilder or Question allocation. Still validate all RR/OPT framing.
        if(a.end<=r.length){
            int p=12;
            while(p<a.end&&q[p]==r[p])p++;
            if(p==a.end)return validRecordEnvelope(r,a.end);
        }
        // Some providers alter question case. Keep the original strict parser
        // and semantic comparisons for every non-identical wire question.
        Question b=parseName(r);
        return b!=null&&a.name.equals(b.name)&&u16(q,a.end-4)==u16(r,b.end-4)&&u16(q,a.end-2)==u16(r,b.end-2)&&validRecordEnvelope(r,b.end);
    }
    /** Validate RR envelopes and OPT option framing, not other RDATA semantics or DNSSEC.
     * Bound name expansion and require complete section lengths, even with TC set. */
    private static boolean validRecordEnvelope(byte[] r,int p){
        int ordinary=u16(r,6)+u16(r,8), count=ordinary+u16(r,10);
        if(count>(r.length-p)/11)return false;
        boolean optSeen=false;
        for(int i=0;i<count;i++){
            int owner=p;
            p=skipWireName(r,p);
            if(p<0||p>r.length-10)return false;
            int type=u16(r,p),len=u16(r,p+8);p+=10;
            if(len>r.length-p)return false;
            int end=p+len;
            // RFC 6891 §6.1: unique OPT, literal root owner, additional section.
            // Unknown option codes remain opaque, but their lengths must fit.
            if(type==41){
                if(optSeen||i<ordinary||r[owner]!=0)return false;
                optSeen=true;
                while(p<end){
                    if(end-p<4)return false;
                    int optionLength=u16(r,p+2);p+=4;
                    if(optionLength>end-p)return false;
                    p+=optionLength;
                }
            }
            p=end;
        }
        return p==r.length;
    }
    /** Bounded backward compression pointer traversal, shared with the cache. */
    static int skipWireName(byte[] r,int start){
        int p=start,end=-1,expanded=0,steps=0,ceiling=start;
        while(p>=12&&p<r.length&&steps++<256){
            int n=r[p++]&255;
            if(n==0)return end<0?p:end;
            if((n&192)==192){
                if(p>=r.length)return -1;
                int target=((n&63)<<8)|(r[p++]&255);
                if(target<12||target>=p-2||target>=ceiling)return -1;
                ceiling=target;if(end<0)end=p;p=target;
            }else{
                if(n>63||n>r.length-p||(expanded+=n+1)>254)return -1;
                p+=n;
            }
        }
        return -1;
    }
    /** Decode a previously envelope-checked name, with the same bounded compression policy. */
    private static String aliasName(byte[] r,int start)throws java.io.IOException {
        if(skipWireName(r,start)<0)throw new java.io.IOException("Nom DNS invalide");
        StringBuilder out=new StringBuilder(); int p=start;
        while(true){int n=r[p++]&255;if(n==0)return out.toString();
            if((n&192)==192){p=((n&63)<<8)|(r[p]&255);continue;}
            if(out.length()>0)out.append('.');
            for(int i=0;i<n;i++){int c=r[p++]&255;if(c<=32||c>=127||c=='.')throw new java.io.IOException("Nom DNS invalide");out.append(asciiLower(c));}
        }
    }
    /** Parse reachable IN CNAMEs from a Resolver-validated DNS response.
     * Only the answer section participates. No external query, persistent history,
     * or allocations for the common response without CNAME records. The limits
     * bound the work and fail closed as a DNS error on unsupported chains. */
    static List<String> reachableAliases(byte[] r,Question q)throws java.io.IOException {
        if(r==null||r.length<12||u16(r,6)==0||(r[3]&15)!=0)return Collections.emptyList();
        if(q.end>r.length)throw new java.io.IOException("Réponse DNS invalide");
        if(u16(r,q.end-2)!=1)return Collections.emptyList();
        Map<String,String> aliases=null; int p=q.end, count=0;
        for(int i=0;i<u16(r,6);i++){
            int owner=p; p=skipWireName(r,p);
            if(p<0||p>r.length-10)throw new java.io.IOException("Réponse DNS invalide");
            int type=u16(r,p),cls=u16(r,p+2),len=u16(r,p+8);p+=10;
            if(len>r.length-p)throw new java.io.IOException("Réponse DNS invalide");
            if(type==5&&cls==1){
                if(++count>64||len==0||skipWireName(r,p)!=p+len)throw new java.io.IOException("Alias DNS invalide");
                String from=aliasName(r,owner),to=aliasName(r,p);
                if(from.isEmpty()||to.isEmpty())throw new java.io.IOException("Alias DNS invalide");
                if(aliases==null)aliases=new HashMap<>();
                String old=aliases.putIfAbsent(from,to);
                if(old!=null&&!old.equals(to))throw new java.io.IOException("Chaîne DNS invalide");
            }
            p+=len;
        }
        if(aliases==null||!aliases.containsKey(q.name))return Collections.emptyList();
        List<String> targets=new ArrayList<>();String name=q.name;
        while(aliases.containsKey(name)){
            name=aliases.get(name);
            if(targets.size()>=32||name.equals(q.name)||targets.contains(name))throw new java.io.IOException("Chaîne DNS invalide");
            targets.add(name);
        }
        return targets;
    }
    /** RFC 6891: without a valid OPT record the UDP payload limit is 512 bytes. */
    public static int udpSize(byte[] q){
        // Only a single additional OPT record can increase the default limit.
        // Reject other headers before parsing or allocating the question name.
        if(q==null||q.length<17||u16(q,6)!=0||u16(q,8)!=0||u16(q,10)!=1)return 512;
        Question a=question(q);if(a==null)return 512;
        int p=a.end;if(p+11>q.length||q[p]!=0||u16(q,p+1)!=41)return 512;
        int len=u16(q,p+9);if(p+11+len!=q.length)return 512;
        return Math.max(512,u16(q,p+3));
    }
    public static byte[] fitUdp(byte[] q,Question a,byte[] response,int mtuLimit){
        // Every accepted EDNS size is at least 512. The common small response
        // fits without re-parsing the query/OPT, while MTU remains mandatory.
        if(response.length<=mtuLimit&&(response.length<=512||response.length<=udpSize(q)))return response;
        byte[] r=error(q,a,response[3]&15);r[2]|=2;return r;
    }
    public static boolean blocked(String name,Set<String> deny,Set<String> allow){
        if(suffix(name,allow))return false;return suffix(name,deny);
    }
    private static boolean suffix(String n,Set<String>s){while(true){if(s.contains(n))return true;int i=n.indexOf('.');if(i<0)return false;n=n.substring(i+1);}}
}
