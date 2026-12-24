package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
public final class RuleStagingTest {
    static int checks;
    static void ok(boolean b){checks++;if(!b)throw new AssertionError("staging "+checks);}
    interface Io {void run()throws IOException;}
    static void fails(Io io)throws IOException{try{io.run();}catch(IOException expected){ok(true);return;}throw new AssertionError("Expected IOException");}
    static InputStream bytes(String s){return new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8));}
    static String list(int n){StringBuilder b=new StringBuilder();for(int i=0;i<n;i++)b.append("||tracker").append(i).append(".example.net^\n");return b.toString();}
    public static void main(String[] args)throws Exception{
        File dir=Files.createTempDirectory("pepouz-stage-test-").toFile();
        try{
            String raw=list(1200)+"@@||safe.tracker0.example.net^\n";
            try(RuleStaging s=new RuleStaging(dir)){
                fails(s::parse);fails(()->s.copyTo(new ByteArrayOutputStream()));
                s.receive(bytes(raw));fails(()->s.copyTo(new ByteArrayOutputStream()));
                RuleParser.Parsed downloaded=s.parse();ok(downloaded.deny.size()==1200);
                RuleParser.Parsed builtIn=RuleParser.parseBoth(bytes("||ads.example.org^\n||tracker0.example.net^\n@@||safe.ads.example.org^\n"));
                Set<String> d=new HashSet<>(downloaded.deny),a=new HashSet<>(downloaded.allow);d.addAll(builtIn.deny);a.addAll(builtIn.allow);a.add("tracker1.example.net");
                FilterIndex old=new FilterIndex(d,a),merged=downloaded.mergeForIndex(builtIn," TRACKER1.EXAMPLE.NET.; invalid ");
                ok(merged.denyCount()==old.denyCount());ok(merged.allowCount()==old.allowCount());ok(merged.payloadBytes()==old.payloadBytes());
                for(int i=0;i<1400;i++){String q="tracker"+i+".example.net";ok(merged.blocked(q)==old.blocked(q));ok(merged.blocked("sub."+q)==old.blocked("sub."+q));}
                ok(merged.blocked("ads.example.org"));ok(!merged.blocked("safe.ads.example.org"));ok(!merged.blocked("safe.tracker0.example.net"));ok(!merged.blocked("tracker1.example.net"));
                ok(builtIn.deny.size()==2);ok(builtIn.allow.size()==1);
                ByteArrayOutputStream out=new ByteArrayOutputStream();s.copyTo(out);ok(Arrays.equals(out.toByteArray(),raw.getBytes(StandardCharsets.UTF_8)));
                s.receive(bytes("||small.example.org^\n"));fails(s::parse);fails(()->s.copyTo(new ByteArrayOutputStream()));
                InputStream tooBig=new InputStream(){int left=RuleParser.MAX_BYTES+1;public int read(){return left-->0?'x':-1;}public int read(byte[] b,int off,int len){if(left==0)return -1;int n=Math.min(left,len);Arrays.fill(b,off,off+n,(byte)'x');left-=n;return n;}};
                fails(()->s.receive(tooBig));fails(s::parse);fails(()->s.copyTo(new ByteArrayOutputStream()));
                Thread.currentThread().interrupt();try{fails(()->s.receive(bytes(raw)));}finally{Thread.interrupted();}fails(s::parse);
            }
            ok(Objects.requireNonNull(dir.list()).length==0);
            RuleParser.Parsed only=RuleParser.parseBoth(bytes("||ads.example.org^\n"));FilterIndex builtin=only.mergeForIndex(only,"safe.ads.example.org");ok(builtin.blocked("ads.example.org"));ok(!builtin.blocked("safe.ads.example.org"));
            // Compaction keeps the old exact decisions without changing source sets.
            Set<String> d=new HashSet<>(Arrays.asList("example.net","a.example.net","b.a.example.net","é.example.org"));Set<String> a=new HashSet<>(Arrays.asList("safe.example.net","x.safe.example.net"));
            FilterIndex f=new FilterIndex(d,a);ok(d.size()==4&&a.size()==2);ok(f.denyCount()==2&&f.allowCount()==1);ok(f.blocked("b.a.example.net"));ok(!f.blocked("x.safe.example.net"));ok(f.blocked("é.example.org"));
            // Same-length unrelated rules must never cause a false parent match.
            Set<String> mixed=new HashSet<>(Arrays.asList("example.net","unrelated.org","a.example.net","b.a.example.net","c.unrelated.net","é.example.org","x.é.example.org","other.org","foo.other.org","a..other.org","end.",""));
            Set<String> exceptions=new HashSet<>(Arrays.asList("safe.example.net","x.safe.example.net","é.example.org"));
            FilterIndex exact=new FilterIndex(mixed,exceptions);
            for(String q:mixed){ok(exact.blocked(q)==CompactIndexTest.old(q,mixed,exceptions));ok(exact.blocked("sub."+q)==CompactIndexTest.old("sub."+q,mixed,exceptions));}
            Random random=new Random(1962);
            for(int round=0;round<100;round++){
                Set<String> deny=new HashSet<>(),allow=new HashSet<>();
                for(int k=0;k<200;k++){
                    String parent="d"+random.nextInt(50)+".example.net";
                    String rule=random.nextBoolean()?parent:"sub"+random.nextInt(10)+"."+parent;
                    (random.nextInt(5)==0?allow:deny).add(rule);
                }
                FilterIndex current=new FilterIndex(deny,allow);
                for(int k=0;k<200;k++){
                    String parent="d"+random.nextInt(60)+".example.net";
                    String q=random.nextBoolean()?parent:"sub"+random.nextInt(10)+"."+parent;
                    ok(current.blocked(q)==CompactIndexTest.old(q,deny,allow));
                }
            }
            System.out.println("Rule staging and peak-memory construction: "+checks+" assertions OK");
        }finally{for(File f:Objects.requireNonNull(dir.listFiles()))f.delete();dir.delete();}
    }
}
