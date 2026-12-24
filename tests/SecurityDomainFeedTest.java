package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public final class SecurityDomainFeedTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("security feed "+checks);checks++;}
    static Set<String> read(String s)throws IOException{return SecurityDomainFeed.read(new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8)));}
    static void reject(String s)throws Exception{try{read(s);throw new AssertionError("accepted malformed feed");}catch(IOException expected){ok(true);}}
    // Reference predicate from the previous production parser, including normalization.
    static boolean reference(String s){
        String n=RuleParser.domain(s);
        return n!=null&&s.indexOf('_')<0&&s.equalsIgnoreCase(n)&&n.substring(n.lastIndexOf('.')+1).matches("[a-z][a-z0-9-]*");
    }
    static void parity(String s)throws Exception{
        boolean accepted;
        try{read(s);accepted=true;}catch(IOException expected){accepted=false;}
        ok(accepted==reference(s));
    }
    static void cancelDuringIteration(int trigger,boolean inExceptions)throws Exception{
        Set<String> backing=new LinkedHashSet<>();
        for(int i=0;i<4096;i++)backing.add("d"+i+".example");
        int[] visited={0};
        Set<String> instrumented=new AbstractSet<String>(){
            public int size(){return backing.size();}
            public boolean contains(Object o){return backing.contains(o);}
            public Iterator<String> iterator(){Iterator<String> it=backing.iterator();return new Iterator<String>(){
                public boolean hasNext(){return it.hasNext();}
                public String next(){String n=it.next();if(++visited[0]==trigger)Thread.currentThread().interrupt();return n;}
            };}
        };
        FilterIndex previous=new FilterIndex(Set.of("previous.example"),Set.of());
        try{
            SecurityDomainFeed.candidate(inExceptions?Set.of("ads.example"):instrumented,
                    inExceptions?instrumented:Set.of(),Set.of("security.example"));
            throw new AssertionError("Interrupted candidate returned");
        }catch(InterruptedIOException expected){
            ok(Thread.currentThread().isInterrupted());ok(visited[0]==trigger);
            ok(backing.size()==4096);ok(previous.blocked("previous.example"));ok(!previous.blocked("security.example"));
        }finally{Thread.interrupted();}
    }
    public static void main(String[] args)throws Exception{
        Set<String> f=read("# synthetic\r\nBAD.example\r\nbad.example\nother.example");
        ok(f.equals(Set.of("bad.example","other.example")));
        try{f.add("x.example");throw new AssertionError();}catch(UnsupportedOperationException expected){ok(true);}
        for(String s:new String[]{"", "# comment", "@@||bad.example^", "||bad.example^", "0.0.0.0 bad.example", "https://bad.example", "bad.example/path", "bad.example ", "LOCALHOST.localdomain", "bad.example.", "bad..example", "-bad.example", "bad-.example", "bad_example.test", "127.0.0.1", "bad.123", "bad.éxample", "bad.example\r", "bad.example\rX", "bad.example\u0000", "x".repeat(255)})reject(s);
        reject("bad.example\n@@||other.example^");
        // A CRLF and a domain split across arbitrary input chunk boundaries.
        byte[] wire="# comment\r\nBAD.example\r\nother.example".getBytes(StandardCharsets.US_ASCII);
        for(int chunk=1;chunk<=wire.length;chunk++){
            final int limit=chunk;
            InputStream fragmented=new ByteArrayInputStream(wire){
                @Override public synchronized int read(byte[] b,int off,int len){return super.read(b,off,Math.min(len,limit));}
            };
            ok(SecurityDomainFeed.read(fragmented).equals(Set.of("bad.example","other.example")));
        }
        String unit="#"+"a".repeat(252)+"\n";
        String padding=unit.repeat((SecurityDomainFeed.MAX_BYTES-12)/unit.length());
        int remaining=SecurityDomainFeed.MAX_BYTES-padding.length()-12;
        String exact=padding+(remaining==0?"":"#"+"a".repeat(remaining-2)+"\n")+"bad.example\n";
        ok(exact.length()==SecurityDomainFeed.MAX_BYTES);
        ok(read(exact).equals(Set.of("bad.example")));
        reject(exact+"\n");
        try{SecurityDomainFeed.read(new InputStream(){public int read(){return 0;}public int read(byte[] b,int o,int l){return 0;}});throw new AssertionError();}catch(IOException expected){ok(true);}
        Random random=new Random(215);
        String alphabet="abcXYZ019-_. /@";
        for(int i=0;i<20000;i++){
            StringBuilder word=new StringBuilder("d.");
            int len=1+random.nextInt(70);
            for(int j=0;j<len;j++)word.append(alphabet.charAt(random.nextInt(alphabet.length())));
            parity(word.toString());
        }
        for(String suffix:new String[]{"a","A","a0","0a","0","a-b","a-","-a","a_b","a".repeat(63),"a".repeat(64),"a.","a..b"})parity("d."+suffix);
        Set<String> base=Set.of("ads.example"),allow=Set.of("safe.bad.example");
        FilterIndex idx=SecurityDomainFeed.candidate(base,allow,f);
        ok(idx.blocked("ads.example"));ok(idx.blocked("bad.example"));ok(idx.blocked("sub.bad.example"));ok(idx.blocked("safe.bad.example"));ok(idx.blocked("sub.safe.bad.example"));ok(!idx.blocked("notbad.example"));ok(!idx.blocked("bad.example.other"));ok(base.size()==1);
        RuleParser.Parsed builtIn=RuleParser.parseBoth(new ByteArrayInputStream("builtin.example\n@@||safe.bad.example^\n".getBytes(StandardCharsets.US_ASCII)));
        RuleParser.Parsed current=RuleParser.parseBoth(new ByteArrayInputStream("ads.example\n@@||other.example^\n".getBytes(StandardCharsets.US_ASCII)));
        FilterIndex combined=SecurityDomainFeed.candidate(current,builtIn,"user.bad.example",f);
        ok(combined.blocked("builtin.example"));ok(combined.blocked("ads.example"));ok(combined.blocked("bad.example"));
        ok(combined.blocked("safe.bad.example"));ok(combined.blocked("other.example"));ok(combined.blocked("user.bad.example"));
        ok(!current.deny.contains("bad.example"));
        // Independent, explicit security exception. It must not bypass an advertising deny.
        FilterIndex separate=SecurityDomainFeed.candidate(Set.of("ads.example","overlap.example","adonly.example","allowedads.example"),
                Set.of("safe.bad.example","overlap.example","allowedads.example"),Set.of("bad.example","overlap.example","adonly.example"),
                Set.of("explicit.bad.example","adonly.example"));
        ok(separate.decision("SAFE.BAD.EXAMPLE.")==FilterIndex.Decision.SECURITY);
        ok(separate.decision("sub.overlap.example")==FilterIndex.Decision.SECURITY);
        ok(separate.decision("explicit.bad.example")==FilterIndex.Decision.ALLOW);
        ok(separate.decision("sub.explicit.bad.example")==FilterIndex.Decision.ALLOW);
        ok(separate.decision("adonly.example")==FilterIndex.Decision.ADVERTISING);
        ok(separate.decision("ads.example")==FilterIndex.Decision.ADVERTISING);
        ok(separate.decision("allowedads.example")==FilterIndex.Decision.ALLOW);
        ok(separate.decision(null)==FilterIndex.Decision.ALLOW);
        ok(separate.decision("notbad.example")==FilterIndex.Decision.ALLOW);
        try{SecurityDomainFeed.candidate(current,builtIn,"",Set.of());throw new AssertionError();}catch(IOException expected){ok(true);}
        try{Thread.currentThread().interrupt();read("bad.example");throw new AssertionError();}catch(InterruptedIOException expected){ok(true);}finally{Thread.interrupted();}
        // A domain in both layers occupies two slots; the total raw bound must hold.
        Set<String> full=new HashSet<>();
        for(int i=0;i<RuleParser.MAX_RULES;i++)full.add("d"+i+".example");
        try{SecurityDomainFeed.validateCapacity(full,allow,Set.of("d0.example","d1.example"));throw new AssertionError();}catch(IOException expected){ok(true);}
        try{SecurityDomainFeed.validateCapacity(full,allow,Set.of("d0.example","extra.example"));throw new AssertionError();}catch(IOException expected){ok(true);}
        full.remove("d1.example");full.remove("d2.example");
        SecurityDomainFeed.validateCapacity(full,allow,Set.of("d0.example","extra.example"));ok(true);
        ok(full.size()==RuleParser.MAX_RULES-2&&!full.contains("extra.example"));
        try{Thread.currentThread().interrupt();SecurityDomainFeed.validateCapacity(full,allow,f);throw new AssertionError();}catch(InterruptedIOException expected){ok(true);}finally{Thread.interrupted();}
        // Cross-list parents, overlaps, distinct exceptions, empty sides and immutable snapshots.
        for(int round=0;round<100;round++){
            Set<String> b=new HashSet<>(),sec=new HashSet<>(),ex=new HashSet<>(),secEx=new HashSet<>();
            for(int i=0;i<80;i++){
                String n=(i%3==0?"sub.":"")+"d"+(i%40)+".example";
                if(random.nextBoolean())b.add(n);
                if(random.nextBoolean())sec.add(n);
                if(random.nextInt(8)==0)ex.add(n);
                if(random.nextInt(8)==0)secEx.add(n);
            }
            if(round%10==0)b.clear();
            if(round%10==1)sec.clear();
            if(round%10==2){sec.clear();sec.addAll(b);}
            Set<String> savedB=new HashSet<>(b),savedS=new HashSet<>(sec),savedE=new HashSet<>(ex),savedSecEx=new HashSet<>(secEx);
            FilterIndex expectedAd=new FilterIndex(b,ex),expectedSec=new FilterIndex(sec,secEx);
            FilterIndex actual=SecurityDomainFeed.candidate(b,ex,sec,secEx);
            ok(b.equals(savedB)&&sec.equals(savedS)&&ex.equals(savedE)&&secEx.equals(savedSecEx));
            boolean hasSecurity=!sec.isEmpty();
            ok(actual.denyCount()==expectedAd.denyCount()+(hasSecurity?expectedSec.denyCount():0)
                    &&actual.allowCount()==expectedAd.allowCount()+(hasSecurity?expectedSec.allowCount():0)
                    &&actual.payloadBytes()==expectedAd.payloadBytes()+(hasSecurity?expectedSec.payloadBytes():0));
            ok(actual.auditSample());
            b.clear();sec.clear();ex.clear();secEx.clear();
            for(int i=0;i<50;i++)for(String prefix:new String[]{"","sub.","deep.sub."}){
                String name=prefix+"d"+i+".example";
                FilterIndex.Decision expected=expectedSec.blocked(name)?FilterIndex.Decision.SECURITY:
                        expectedAd.blocked(name)?FilterIndex.Decision.ADVERTISING:FilterIndex.Decision.ALLOW;
                ok(actual.blocked(name)==(expected!=FilterIndex.Decision.ALLOW));
                ok(actual.decision(name)==expected);
            }
        }
        try{Thread.currentThread().interrupt();SecurityDomainFeed.candidate(base,allow,f);throw new AssertionError();}catch(InterruptedIOException expected){ok(true);}finally{Thread.interrupted();}
        for(boolean exceptions:new boolean[]{false,true})for(int trigger:new int[]{1,1000,4097,5000})cancelDuringIteration(trigger,exceptions);
        try{Thread.currentThread().interrupt();FilterIndex historical=new FilterIndex(base,allow);ok(historical.blocked("ads.example"));ok(Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        System.out.println("SecurityDomainFeed: "+checks+" assertions OK");
    }
}
