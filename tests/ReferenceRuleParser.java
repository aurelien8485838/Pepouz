package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Deliberately limited DNS suffix grammar. Unsupported Adblock modifiers are ignored. */
public final class ReferenceRuleParser {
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
        FilterIndex mergeForIndex(Parsed builtIn,String user){
            if(builtIn!=this){mutableDeny.addAll(builtIn.deny);mutableAllow.addAll(builtIn.allow);}
            for(String s:user.split("[\\s,;]+")){String n=domain(s);if(n!=null)mutableAllow.add(n);}
            return new FilterIndex(deny,allow);
        }
    }
    private static void add(Set<String> set,String s)throws IOException{String d=domain(s);if(d!=null)set.add(d);if(set.size()>MAX_RULES)throw new IOException("Trop de règles");}
    private static void line(String s,Set<String>d,Set<String>a)throws IOException{
        s=s.trim();if(s.isEmpty()||s.startsWith("!")||s.startsWith("#"))return;
        if(s.startsWith("@@||")&&s.endsWith("^")){add(a,s.substring(4,s.length()-1));return;}
        if(s.startsWith("||")&&s.endsWith("^")){add(d,s.substring(2,s.length()-1));return;}
        int comment=s.indexOf('#');if(comment>=0)s=s.substring(0,comment).trim();
        String[] fields=s.split("\\s+");
        if(fields.length>1&&(fields[0].equals("0.0.0.0")||fields[0].equals("127.0.0.1")||fields[0].equals("::")||fields[0].equals("::1"))){for(int i=1;i<fields.length;i++)add(d,fields[i]);}
        else if(fields.length==1)add(d,s);
    }
    public static Parsed parseBoth(InputStream in)throws IOException{
        HashSet<String>d=new HashSet<>(),a=new HashSet<>();
        try(InputStream r=new BufferedInputStream(in)){ByteArrayOutputStream buf=new ByteArrayOutputStream();int n,total=0;boolean over=false,first=true;
            while((n=r.read())!=-1){if(++total>MAX_BYTES)throw new IOException("Liste trop volumineuse");if((total&8191)==0&&Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                if(n=='\n'){if(!over){String s=buf.toString("UTF-8");if(first&&s.startsWith("\ufeff"))s=s.substring(1);line(s,d,a);}first=false;buf.reset();over=false;}
                else if(!over){if(buf.size()==MAX_LINE){over=true;buf.reset();}else buf.write(n);}
            }
            if(!over&&buf.size()>0){String s=buf.toString("UTF-8");if(first&&s.startsWith("\ufeff"))s=s.substring(1);line(s,d,a);}
        }return new Parsed(d,a);
    }
    static Parsed downloaded(InputStream in)throws IOException{
        Parsed p=parseBoth(in);if(p.deny.size()<1000)throw new IOException("Liste trop courte");return p;
    }
    public static Set<String> parse(InputStream in,boolean exceptions)throws IOException{Parsed p=parseBoth(in);return exceptions?p.allow:p.deny;}
}
