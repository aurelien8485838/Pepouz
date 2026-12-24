package fr.pepouz.app;
import java.io.*;import java.nio.charset.StandardCharsets;import java.util.*;
public final class FilterTest {
 static int checks;static void ok(boolean b){checks++;if(!b)throw new AssertionError("filter "+checks);}
 static RuleParser.Parsed parse(String s)throws IOException{return RuleParser.parseBoth(new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8)));}
 public static void main(String[] args)throws Exception{
  RuleParser.Parsed p=parse("\ufeff||ads.example.org^\n@@||safe.ads.example.org^\n0.0.0.0 a.example.org b.example.org # comment\n::1 c.example.org\nD.Example.org.\n||ignored.example.org^$important\n"+"x".repeat(5000)+"\nlast.example.org");
  ok(p.deny.size()==6);ok(p.allow.size()==1);ok(p.deny.contains("last.example.org"));ok(!p.deny.contains("ignored.example.org"));ok(p.deny.contains("b.example.org"));ok(p.deny.contains("c.example.org"));
  for(String n:new String[]{"127.0.0.1","-a.org","a-.org","a..org","*.org","http://example.org","a".repeat(64)+".org"})ok(RuleParser.domain(n)==null);
  FilterIndex f=new FilterIndex(Set.of("example.org","ads.example.org","x.safe.example.org","other.org"),Set.of("safe.example.org","x.safe.example.org"));
  ok(f.denyCount()==2);ok(f.allowCount()==1);ok(f.blocked("ADS.EXAMPLE.ORG."));ok(!f.blocked("safe.example.org"));ok(!f.blocked("x.safe.example.org"));ok(!f.blocked("notexample.org"));ok(!f.blocked(null));ok(f.blocked("other.org"));
  Random r=new Random(140);Set<String>d=new HashSet<>(),a=new HashSet<>();for(int i=0;i<10000;i++){String n="d"+r.nextInt(300)+".example.org";d.add(n);if(i%7==0)a.add("safe."+n);if(i%3==0)d.add("sub."+n);}f=new FilterIndex(d,a);
  for(int i=0;i<20000;i++){String n=(i%3==0?"safe.":i%3==1?"sub.":"")+"d"+r.nextInt(500)+".example.org";ok(f.blocked(n)==Dns.blocked(n,d,a));}
  ok(f.denyCount()<d.size());
  System.out.println("Synthetic deny set: "+d.size()+" before, "+f.denyCount()+" after compaction");
  FilterIndex weird=new FilterIndex(Set.of("example.org"),Set.of("safe.example.org"));
  ok(weird.blocked("prefix!.example.org"));ok(!weird.blocked("prefix!.safe.example.org"));
  try{RuleParser.downloaded(new ByteArrayInputStream("example.org".getBytes(StandardCharsets.UTF_8)));throw new AssertionError("short list");}catch(IOException expected){ok(true);}
  StringBuilder list=new StringBuilder();for(int i=0;i<1000;i++)list.append("d").append(i).append(".example.org\n");
  ok(RuleParser.downloaded(new ByteArrayInputStream(list.toString().getBytes(StandardCharsets.UTF_8))).deny.size()==1000);
  try{RuleParser.downloaded(new ByteArrayInputStream("example.org\n".repeat(1000).getBytes(StandardCharsets.UTF_8)));throw new AssertionError("duplicate list");}catch(IOException expected){ok(true);}
  try{RuleParser.parseBoth(new ByteArrayInputStream(new byte[RuleParser.MAX_BYTES+1]));throw new AssertionError("size limit");}catch(IOException expected){ok(true);}
  // Independent immutable layers: replacement, expiry, overlap and exceptions.
  FilterIndex ads=new FilterIndex(Set.of("ads.example","overlap.example","allowed.example"),Set.of("allowed.example"));
  FilterIndex both=FilterIndex.withSecurity(ads,Set.of("bad.example","overlap.example","exception.example"),Set.of("exception.example"));
  FilterIndex nextAds=new FilterIndex(Set.of("new.example","overlap.example","exception.example"),Set.of("bad.example"));
  FilterIndex next=both.replaceAdvertising(nextAds);
  ok(next.decision("bad.example")==FilterIndex.Decision.SECURITY);
  ok(next.decision("overlap.example")==FilterIndex.Decision.SECURITY);
  ok(next.decision("exception.example")==FilterIndex.Decision.ADVERTISING);
  ok(next.decision("new.example")==FilterIndex.Decision.ADVERTISING);
  ok(!next.blocked("ads.example"));ok(both.blocked("ads.example"));ok(!both.blocked("new.example"));
  ok(next.hasSecurityExceptions());ok(next.auditSample());
  FilterIndex noAds=next.withoutAdvertising();
  ok(noAds.decision("bad.example")==FilterIndex.Decision.SECURITY);
  ok(noAds.decision("overlap.example")==FilterIndex.Decision.SECURITY);
  ok(!noAds.blocked("new.example"));ok(!noAds.blocked("exception.example"));
  ok(noAds.hasSecurityExceptions());ok(noAds.auditSample());ok(noAds.withoutAdvertising()==noAds);
  FilterIndex noSec=next.withoutSecurity();
  ok(noSec.decision("overlap.example")==FilterIndex.Decision.ADVERTISING);
  ok(noSec.decision("exception.example")==FilterIndex.Decision.ADVERTISING);
  ok(!noSec.blocked("bad.example"));ok(!noSec.hasSecurityExceptions());ok(noSec.auditSample());
  ok(noSec.withoutSecurity()==noSec);ok(noAds.withoutSecurity().denyCount()==0);
  ok(next.replaceAdvertising(nextAds)==next);
  try{next.replaceAdvertising(both);throw new AssertionError("accepted composite advertising baseline");}catch(IllegalArgumentException expected){ok(true);}
  ok(next.withoutSecurity().payloadBytes()==nextAds.payloadBytes());
  ok(noAds.replaceAdvertising(nextAds).payloadBytes()==next.payloadBytes());
  System.out.println("Filter parser/index: "+checks+" assertions OK; 20000 differential queries");
 }
}
