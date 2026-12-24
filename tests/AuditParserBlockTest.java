package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public final class AuditParserBlockTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("block parser "+(checks+1));checks++;}
    static InputStream split(byte[] b,int chunk){return new ByteArrayInputStream(b){@Override public synchronized int read(byte[] dst,int off,int len){return super.read(dst,off,Math.min(chunk,len));}};}
    static void equal(byte[] b,int chunk)throws IOException{
        RuleParser.Parsed p=RuleParser.parseBoth(split(b,chunk));
        ReferenceRuleParser.Parsed old=ReferenceRuleParser.parseBoth(new ByteArrayInputStream(b));
        ok(p.deny.equals(old.deny));ok(p.allow.equals(old.allow));
    }
    interface Io{void run()throws IOException;}
    static void fails(Io io)throws IOException{try{io.run();}catch(IOException e){ok(true);return;}throw new AssertionError("expected IOException");}
    public static void main(String[] args)throws Exception{
        String[] cases={"bare.example.net # comment", "0.0.0.0\tfirst.example.net\u000bsecond.example.net\fthird.example.net", "a.example.net\u00a0b.example.net", "BARE.EXAMPLE.NET.", "bare.example.net\u0000", "", "\ufeff||ads.example.org^\r\n@@||safe.ads.example.org^\n", "0.0.0.0 a.example.net b.example.net # c\n", "||ads.example.net^$bad\n", "last.example.net", "\n\ufeffads.example.net\n", "x".repeat(4096)+"\nlast.example.net", "x".repeat(4097)+"\nlast.example.net", "#".repeat(8191)+"\nlast.example.net", "é.example.net\n", "\r\n\n"};
        String[] prefixes={"0.0.0.0","127.0.0.1","::","::1","0.0.0.00","127.0.0.10","::2","other.example.net"};
        String[] spaces={" ","\t","\u000b","\f","\r"," \t\f ","\u00a0","\u0000"};
        for(String prefix:prefixes)for(String sep:spaces)for(String tail:new String[]{"a.example.net", "a.example.net"+sep+"B.EXAMPLE.NET.","invalid"+sep+"c.example.net # comment", ""})
            equal((prefix+sep+tail).getBytes(StandardCharsets.UTF_8),7);
        for(String s:cases)for(int c:new int[]{1,2,7,4095,4096,8191,8192})equal(s.getBytes(StandardCharsets.UTF_8),c);
        Random r=new Random(1905);
        for(int i=0;i<1000;i++){ByteArrayOutputStream b=new ByteArrayOutputStream();for(int j=0;j<20;j++){byte[] x=cases[r.nextInt(cases.length)].getBytes(StandardCharsets.UTF_8);if(x.length>0&&r.nextBoolean())x[r.nextInt(x.length)]=(byte)r.nextInt(256);b.write(x);b.write('\n');}equal(b.toByteArray(),1+r.nextInt(8192));}
        ok(RuleParser.parseBoth(new ByteArrayInputStream(new byte[RuleParser.MAX_BYTES])).deny.isEmpty());
        fails(()->RuleParser.parseBoth(new ByteArrayInputStream(new byte[RuleParser.MAX_BYTES+1])));
        fails(()->RuleParser.parseBoth(new InputStream(){public int read(){return 0;}public int read(byte[] b,int o,int l){return 0;}}));
        Thread.currentThread().interrupt();try{fails(()->RuleParser.parseBoth(new ByteArrayInputStream(new byte[0])));}finally{Thread.interrupted();}
        // A stream may request cancellation during close, after the last read.
        try{
            RuleParser.parseBoth(new ByteArrayInputStream("ads.example.org".getBytes(StandardCharsets.UTF_8)){
                @Override public void close(){Thread.currentThread().interrupt();}
            });throw new AssertionError("cancelled close accepted");
        }catch(InterruptedIOException expected){ok(Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        RuleParser.Parsed p=RuleParser.parseBoth(new ByteArrayInputStream("ads.example.org".getBytes(StandardCharsets.UTF_8)));
        Thread.currentThread().interrupt();try{
            try{p.mergeForIndex(p,"safe.ads.example.org");throw new AssertionError("cancelled merge accepted");}
            catch(InterruptedIOException expected){ok(Thread.currentThread().isInterrupted());ok(p.allow.isEmpty());}
        }finally{Thread.interrupted();}
        ok(p.mergeForIndex(p,"safe.ads.example.org").blocked("ads.example.org"));
        System.out.println("Audit block parser: "+checks+" assertions OK");
    }
}
