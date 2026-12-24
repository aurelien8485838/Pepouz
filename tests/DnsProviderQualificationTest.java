package fr.pepouz.app;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
public final class DnsProviderQualificationTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("Qualification #"+checks);checks++;}
    public static void main(String[] args)throws Exception{
        for(Net.DnsProfile profile:Net.DnsProfile.values())for(boolean secondary:new boolean[]{false,true}){
            byte[] q=DnsProviderQualification.query("example.com",1,42);byte[] good=NetworkTest.answer(q,10);
            AtomicInteger calls=new AtomicInteger();AtomicLong clock=new AtomicLong();Net.Budget budget=new Net.Budget(12000,clock::get);
            String expected;
            switch(profile){
                case STANDARD: expected=secondary?"https://dns.google/dns-query":"https://cloudflare-dns.com/dns-query";break;
                case PROTECTIVE_CANDIDATE: expected=secondary?"https://doh.cleanbrowsing.org/doh/security-filter/":"https://security.cloudflare-dns.com/dns-query";break;
                case PROTECTIVE_QUAD9_CANDIDATE: expected=secondary?"tls://dns.quad9.net:853":"https://security.cloudflare-dns.com/dns-query";break;
                case PROTECTIVE_CONTROLD_CANDIDATE: expected=secondary?"https://freedns.controld.com/p1":"https://security.cloudflare-dns.com/dns-query";break;
                default: throw new AssertionError("Unexpected DNS profile");
            }
            ok(Net.probeEndpoint(q,profile,secondary,budget,(url,query,b)->{calls.incrementAndGet();ok(url.equals(expected));ok(query==q&&b==budget);return good;})==good);ok(calls.get()==1);
            calls.set(0);try{Net.probeEndpoint(q,profile,secondary,budget,(url,query,b)->{calls.incrementAndGet();throw new IOException();});throw new AssertionError();}catch(IOException e){ok(calls.get()==1);}
            calls.set(0);try{Net.probeEndpoint(q,profile,secondary,budget,(url,query,b)->{calls.incrementAndGet();return new byte[0];});throw new AssertionError();}catch(IOException e){ok(calls.get()==1);}
            ok(DnsProviderQualification.describe(q,good).equals("0\t0\t1\t0\t1\t0"));
            java.util.Arrays.fill(good,good.length-4,good.length,(byte)0);ok(DnsProviderQualification.describe(q,good).equals("0\t0\t1\t1\t0\t0"));
            ok(DnsProviderQualification.describe(q,Dns.error(q,Dns.question(q),3)).equals("3\t0\t0\t0\t0\t0"));
            // Valid envelope with wrong A RDATA length is rejected by probe reporting.
            byte[] malformed=java.util.Arrays.copyOf(good,good.length-1);Dns.put(malformed,q.length+10,3);ok(Dns.validResponse(q,malformed));
            try{DnsProviderQualification.describe(q,malformed);throw new AssertionError();}catch(IOException e){ok(true);}
        }
        byte[] q6=DnsProviderQualification.query("test.joindns4.eu",28,65535);ok(Dns.question(q6).name.equals("test.joindns4.eu"));ok(Dns.u16(q6,q6.length-4)==28);ok(Dns.u16(q6,0)==65535);
        try{DnsProviderQualification.query("private.example",1,0);throw new AssertionError();}catch(IllegalArgumentException e){ok(true);}
        try{DnsProviderQualification.query("example.com",255,0);throw new AssertionError();}catch(IllegalArgumentException e){ok(true);}
        byte[] base=Dns.error(q6,Dns.question(q6),3);
        ok(DnsProviderQualification.extended(q6,base).equals("3\t-1\t-"));
        byte[] opt=java.util.Arrays.copyOf(base,base.length+11+15);int p=base.length;
        Dns.put(opt,10,1);Dns.put(opt,p+1,41);Dns.put(opt,p+3,1232);opt[p+5]=1;Dns.put(opt,p+9,15);
        Dns.put(opt,p+11,15);Dns.put(opt,p+13,5);Dns.put(opt,p+15,15);opt[p+17]='x';opt[p+18]='y';opt[p+19]='z';
        Dns.put(opt,p+20,15);Dns.put(opt,p+22,2);Dns.put(opt,p+24,18);
        ok(DnsProviderQualification.extended(q6,opt).equals("19\t0\t15,18"));
        Dns.put(opt,p+24,15);ok(DnsProviderQualification.extended(q6,opt).equals("19\t0\t15"));
        opt[p+6]=1;ok(DnsProviderQualification.extended(q6,opt).equals("19\t1\t15"));
        byte[] shortEde=java.util.Arrays.copyOf(opt,opt.length-1);Dns.put(shortEde,p+9,14);Dns.put(shortEde,p+22,1);
        try{DnsProviderQualification.extended(q6,shortEde);throw new AssertionError();}catch(IOException e){ok(true);}
        try{DnsProviderQualification.extended(q6,java.util.Arrays.copyOf(opt,opt.length-1));throw new AssertionError();}catch(IOException e){ok(true);}
        byte[] edns=DnsProviderQualification.queryEdns("example.com",1,42);
        byte[] classic=DnsProviderQualification.query("example.com",1,42);
        ok(edns.length==classic.length+11);ok(Dns.u16(edns,10)==1);
        ok(Dns.u16(edns,classic.length+1)==41);ok(Dns.u16(edns,classic.length+3)==1232);
        ok(Dns.u16(edns,classic.length+9)==0);ok(Dns.question(edns).end==classic.length);
        byte[] candidate= DnsProviderQualification.query("example.com",1,42);
        byte[] answer=NetworkTest.answer(candidate,10);
        AtomicInteger candidateCalls=new AtomicInteger();
        Net.Budget candidateBudget=new Net.Budget(12000);
        ok(DnsProviderQualification.probeCandidate(candidate,candidateBudget,(url,query,b)->{
            candidateCalls.incrementAndGet();ok(url.equals("https://doh.cleanbrowsing.org/doh/security-filter/"));ok(query==candidate&&b==candidateBudget);return answer;
        })==answer);ok(candidateCalls.get()==1);
        try{DnsProviderQualification.probeCandidate(candidate,candidateBudget,(url,query,b)->new byte[0]);throw new AssertionError();}catch(IOException e){ok(true);}
        try{DnsProviderQualification.probeCandidate(new byte[0],candidateBudget,(url,query,b)->{throw new AssertionError();});throw new AssertionError();}catch(IOException e){ok(true);}
        System.out.println("DNS provider qualification: "+checks+" assertions OK (fixed public names, one endpoint, aggregate response)");
    }
}
