package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Set;
public final class ScopedAdvertisingFeedTest {
    static ByteArrayInputStream bytes(String s){return new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8));}
    static void reject(String s)throws Exception{try{ScopedAdvertisingFeed.read(bytes(s),Set.of());throw new AssertionError("accepted invalid format");}catch(IOException expected){}}
    public static void main(String[] args)throws Exception{
        String h="pepouz:ads:scope:v1\n",body=h+"e:ads.test\ne:child.ads.test\ns:suffix.test\ne:safe.test\n";
        ScopedAdvertisingFeed.Parsed parsed=ScopedAdvertisingFeed.parse(bytes(body));
        if(!parsed.exact.equals(Set.of("ads.test","child.ads.test","safe.test"))||!parsed.suffix.equals(Set.of("suffix.test")))throw new AssertionError("scope lost");
        // Every top-level letter counts, from ".ai" to ".za".
        if(ScopedAdvertisingFeed.parse(bytes(h+"e:ads.ai\ns:ads.za\n")).suffix.size()!=1)throw new AssertionError("first and last letters");
        try{parsed.exact.add("injected.test");throw new AssertionError("mutable exact");}catch(UnsupportedOperationException expected){}
        try{parsed.suffix.clear();throw new AssertionError("mutable suffix");}catch(UnsupportedOperationException expected){}
        FilterIndex i=parsed.index(Set.of("safe.test"));
        if(!parsed.index(Set.of()).blocked("safe.test"))throw new AssertionError("exceptions persisted across indexes");
        if(!i.blocked("ads.test")||!i.blocked("child.ads.test")||i.blocked("x.ads.test")||i.blocked("x.child.ads.test")||!i.blocked("x.suffix.test")||i.blocked("safe.test"))throw new AssertionError("scope");
        try{SecurityDomainFeed.read(bytes(body));throw new AssertionError("legacy accepted scoped body");}catch(IOException expected){}
        for(String bad:new String[]{"",h,h+"ads.test\n",h+"x:ads.test\n",h+"e:ADS.test\n",h+"e:ads.test.\n",h+"e:ads_test.test\n",h+"e:ads.123\n",h+"e:ads.test",h+"e:ads.test\ne:ads.test\n",h+"e:ads.test\r\n",h+"e:é.test\n",h+"\n"})reject(bad);
        // A stream may split every token/header/line across reads. Never fall
        // back to per-byte reads, and close on success or invalid progress.
        final byte[] raw=body.getBytes(StandardCharsets.US_ASCII);
        final boolean[] closed={false};
        InputStream fragmented=new InputStream(){
            int at;
            public int read(){throw new AssertionError("per-byte read");}
            public int read(byte[] b,int off,int len){if(at==raw.length)return -1;int n=Math.min(3,Math.min(len,raw.length-at));System.arraycopy(raw,at,b,off,n);at+=n;return n;}
            public void close(){closed[0]=true;}
        };
        if(!ScopedAdvertisingFeed.parse(fragmented).exact.equals(parsed.exact)||!closed[0])throw new AssertionError("fragmented read");
        for(int result:new int[]{0,-2,8193}){
            closed[0]=false;
            InputStream bad=new InputStream(){
                public int read(){throw new AssertionError("per-byte read");}
                public int read(byte[] b,int off,int len){return result;}
                public void close(){closed[0]=true;}
            };
            try{ScopedAdvertisingFeed.parse(bad);throw new AssertionError("accepted invalid read");}catch(IOException expected){}
            if(!closed[0])throw new AssertionError("invalid input leaked");
        }
        try{
            InputStream cancelled=new ByteArrayInputStream(raw){
                public int read(byte[] b,int off,int len){Thread.currentThread().interrupt();return super.read(b,off,len);}
            };
            try{ScopedAdvertisingFeed.parse(cancelled);throw new AssertionError("accepted cancelled input");}catch(InterruptedIOException expected){}
        }finally{Thread.interrupted();}
        StringBuilder many=new StringBuilder(h);for(int n=0;n<=100000;n++)many.append("e:a").append(n).append(".test\n");reject(many.toString());
        Thread.currentThread().interrupt();try{reject(body);}finally{Thread.interrupted();}
        System.out.println("Scoped feed: scope, legacy rejection, malformed input, capacity and cancellation passed");
    }
}
