package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Deliberately limited DNS suffix grammar. Unsupported Adblock modifiers are ignored. */
public final class RuleParser {
    static final int MAX_RULES=400000, MAX_LINE=4096, MAX_BYTES=16*1024*1024;
    public static String domain(String s){
        if(s==null)return null;
        s=s.trim().toLowerCase(Locale.ROOT);if(s.endsWith("."))s=s.substring(0,s.length()-1);
        if(s.length()>253||s.indexOf('.')<1||s.equals("localhost.localdomain"))return null;
        int label=0;boolean nonNumeric=false;
        for(int i=0;i<s.length();i++){char c=s.charAt(i);if(c=='.'){if(label==0||label>63||s.charAt(i-1)=='-')return null;label=0;}else{if(!(c>='a'&&c<='z'||c>='0'&&c<='9'||c=='-'||c=='_')||(label==0&&c=='-'))return null;if(c<'0'||c>'9')nonNumeric=true;label++;}}
        return label==0||label>63||s.endsWith("-")||!nonNumeric?null:s;
    }
    public static final class Parsed {
        final Set<String> deny,allow;
        private final Set<String> mutableDeny,mutableAllow;
        Parsed(Set<String>d,Set<String>a){mutableDeny=d;mutableAllow=a;deny=Collections.unmodifiableSet(d);allow=Collections.unmodifiableSet(a);}
        // Exclusive, unpublished accumulator used by Rules.build; no large set clone.
        FilterIndex mergeForIndex(Parsed builtIn,String user)throws IOException{
            mergeRules(builtIn,user);
            FilterIndex index=new FilterIndex(deny,allow);
            checkInterrupted();
            return index;
        }
        // Exclusive unpublished accumulator, shared by ordinary and security builds.
        void mergeRules(Parsed builtIn,String user)throws IOException{
            checkInterrupted();
            if(builtIn!=this){mutableDeny.addAll(builtIn.deny);mutableAllow.addAll(builtIn.allow);}
            for(String s:user.split("[\\s,;]+")){String n=domain(s);if(n!=null)mutableAllow.add(n);}
            checkInterrupted();
        }
    }
    static void checkInterrupted()throws InterruptedIOException{if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();}
    private static void add(Set<String> set,String s)throws IOException{String d=domain(s);if(d!=null)set.add(d);if(set.size()>MAX_RULES)throw new IOException("Trop de règles");}
    private static boolean asciiSpace(char ch){return ch==' '||ch=='\t'||ch=='\n'||ch=='\r'||ch=='\f'||ch=='\u000b';}
    private static void line(String s,Set<String>d,Set<String>a)throws IOException{
        s=s.trim();if(s.isEmpty()||s.startsWith("!")||s.startsWith("#"))return;
        if(s.startsWith("@@||")&&s.endsWith("^")){add(a,s.substring(4,s.length()-1));return;}
        if(s.startsWith("||")&&s.endsWith("^")){add(d,s.substring(2,s.length()-1));return;}
        int comment=s.indexOf('#');if(comment>=0)s=s.substring(0,comment).trim();
        // The default Java regex \s matches these six ASCII characters only.
        // A single token needs neither a regex nor a temporary String array.
        int end=0;
        while(end<s.length()&&!asciiSpace(s.charAt(end)))end++;
        if(end==s.length()){add(d,s);return;}
        // Only hosts prefixes admit multiple tokens. Do not allocate an array or
        // substrings for unsupported lines; scan each accepted token once.
        if(!((end==7&&s.startsWith("0.0.0.0"))||(end==9&&s.startsWith("127.0.0.1"))
                ||(end==2&&s.startsWith("::"))||(end==3&&s.startsWith("::1"))))return;
        while(end<s.length()){
            while(end<s.length()&&asciiSpace(s.charAt(end)))end++;
            int start=end;
            while(end<s.length()&&!asciiSpace(s.charAt(end)))end++;
            if(start<end)add(d,s.substring(start,end));
        }
    }
    public static Parsed parseBoth(InputStream in)throws IOException{
        HashSet<String>d=new HashSet<>(),a=new HashSet<>();
        try(InputStream r=in){
            byte[] chunk=new byte[8192],buf=new byte[MAX_LINE];int used=0,total=0;boolean over=false,first=true;
            while(true){
                checkInterrupted();
                int n=r.read(chunk,0,Math.min(chunk.length,MAX_BYTES-total+1));
                checkInterrupted();
                if(n==-1)break;
                if(n<=0||n>chunk.length||n>MAX_BYTES-total)throw new IOException("Liste trop volumineuse ou lecture invalide");
                total+=n;
                for(int i=0;i<n;i++){
                    byte value=chunk[i];
                    if(value=='\n'){
                        if(!over){String s=new String(buf,0,used,StandardCharsets.UTF_8);if(first&&s.startsWith("\ufeff"))s=s.substring(1);line(s,d,a);}
                        first=false;used=0;over=false;
                    }else if(!over){if(used==MAX_LINE){over=true;used=0;}else buf[used++]=value;}
                }
            }
            if(!over&&used>0){String s=new String(buf,0,used,StandardCharsets.UTF_8);if(first&&s.startsWith("\ufeff"))s=s.substring(1);line(s,d,a);}
        }
        checkInterrupted();
        return new Parsed(d,a);
    }
    static Parsed downloaded(InputStream in)throws IOException{
        Parsed p=parseBoth(in);if(p.deny.size()<1000)throw new IOException("Liste trop courte");return p;
    }
    public static Set<String> parse(InputStream in,boolean exceptions)throws IOException{Parsed p=parseBoth(in);return exceptions?p.allow:p.deny;}
}
