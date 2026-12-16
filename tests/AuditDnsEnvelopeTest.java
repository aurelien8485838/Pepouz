package fr.bloquepub.app;
import java.util.Arrays;
import java.util.Random;
public final class AuditDnsEnvelopeTest {
    private static int checks;
    private static void ok(boolean b,String description){if(!b)throw new AssertionError(description+" (#"+(checks+1)+")");checks++;}
    public static void main(String[] args)throws Exception{
        byte[] q=NetworkTest.query();
        ok(Dns.question(q)!=null,"normal question");
        ok(Dns.question(Arrays.copyOf(q,q.length+1))==null,"unannounced trailing byte");
        for(int p:new int[]{6,8,10}){byte[] b=q.clone();Dns.put(b,p,1);ok(Dns.question(b)==null,"missing record section "+p);}
        byte[] edns=Arrays.copyOf(q,q.length+11);Dns.put(edns,10,1);Dns.put(edns,q.length+1,41);Dns.put(edns,q.length+3,1232);
        ok(Dns.question(edns)!=null,"valid EDNS");ok(Dns.udpSize(edns)==1232,"EDNS size");
        for(int len=q.length;len<edns.length;len++)ok(Dns.question(Arrays.copyOf(edns,len))==null,"truncated EDNS "+len);
        byte[] invalid=edns.clone();Dns.put(invalid,q.length+9,1);ok(Dns.question(invalid)==null,"incorrect RDLENGTH");
        byte[] rr=NetworkTest.answer(q,10);rr[2]=1;rr[3]=0;ok(Dns.question(rr)!=null,"well formed record envelope, not semantic validation");
        byte[] malformed=Arrays.copyOf(rr,rr.length-1);ok(Dns.question(malformed)==null,"truncated RDATA");
        ok(Dns.validResponse(q,NetworkTest.answer(q,10)),"normal response");
        ok(!Dns.validResponse(Arrays.copyOf(q,q.length+1),NetworkTest.answer(q,10)),"malformed original question");
        ok(Dns.udpSize(null)==512,"null limit");
        // RFC 6891: OPT is unique, at the root and only in the additional section.
        byte[] options=opt(q,new byte[]{(byte)0xfd,(byte)0xe9,0,2,7,9,0,12,0,0});
        ok(Dns.question(options)!=null,"valid opaque EDNS options");
        ok(Dns.udpSize(options)==1232,"valid options retain UDP limit");
        ok(Dns.validResponse(q,response(options)),"valid EDNS response");
        for(int n=1;n<4;n++)rejectOpt(q,opt(q,new byte[n]),"truncated option header "+n);
        rejectOpt(q,opt(q,new byte[]{0,12,0,1}),"option data absent");
        rejectOpt(q,opt(q,new byte[]{0,12,(byte)255,(byte)255,1}),"option length overflow");
        rejectOpt(q,opt(q,new byte[]{0,12,0,0,1}),"trailing partial option");
        byte[] two=Arrays.copyOf(options,options.length+11);
        System.arraycopy(edns,q.length,two,options.length,11);Dns.put(two,10,2);
        rejectOpt(q,two,"duplicate OPT");
        for(int section:new int[]{6,8}){byte[] wrong=edns.clone();Dns.put(wrong,10,0);Dns.put(wrong,section,1);rejectOpt(q,wrong,"misplaced OPT "+section);}
        byte[] owner=Arrays.copyOf(edns,edns.length+2);System.arraycopy(edns,q.length+1,owner,q.length+3,10);
        owner[q.length]=1;owner[q.length+1]='x';owner[q.length+2]=0;
        rejectOpt(q,owner,"non-root OPT owner");
        byte[] compressed=Arrays.copyOf(edns,edns.length+1);System.arraycopy(edns,q.length+1,compressed,q.length+2,10);
        compressed[q.length]=(byte)0xc0;compressed[q.length+1]=(byte)(q.length-5);
        rejectOpt(q,compressed,"compressed OPT owner");
        // Ordinary RR envelopes remain accepted, including an OPT after an RR.
        byte[] mixed=Arrays.copyOf(rr,rr.length+11);System.arraycopy(edns,q.length,mixed,rr.length,11);Dns.put(mixed,10,1);
        ok(Dns.question(mixed)!=null,"ordinary RR followed by OPT");
        ok(Dns.validResponse(q,response(mixed)),"response with ordinary RR and OPT");
        ok(Dns.validResponse(options,NetworkTest.answer(options,30)),"synthetic answer precedes OPT");
        RuleRuntime policy=new RuleRuntime();java.util.concurrent.atomic.AtomicInteger upstream=new java.util.concurrent.atomic.AtomicInteger();
        Resolver resolver=new Resolver(x->{upstream.incrementAndGet();return NetworkTest.answer(x,30);},()->0L,()->policy.current().generation());
        NetworkDiagnostics stats=new NetworkDiagnostics();
        byte[] badQuery=opt(q,new byte[]{0,12,0,1});
        for(int channel=0;channel<4;channel++){
            int calls=upstream.get();
            try{DnsPolicy.resolveCurrent(badQuery,policy::current,resolver,stats,channel,()->0L);throw new AssertionError("malformed query forwarded");}
            catch(java.io.IOException expected){ok(upstream.get()==calls,"malformed query rejected before upstream "+channel);}
            ok(Dns.validResponse(options,DnsPolicy.resolveCurrent(options,policy::current,resolver,stats,channel,()->0L)),"valid EDNS across logical channel "+channel);
            ok(upstream.get()==calls+1,"valid EDNS reaches synthetic upstream "+channel);
        }
        Random optionsRandom=new Random(6891);
        for(int i=0;i<10000;i++){
            int n=optionsRandom.nextInt(64);byte[] data=new byte[n+4];optionsRandom.nextBytes(data);
            Dns.put(data,2,n);byte[] good=opt(q,data);
            ok(Dns.question(good)!=null&&Dns.validResponse(q,response(good)),"opaque option "+i);
            Dns.put(data,2,n+1);byte[] bad=opt(q,data);
            ok(Dns.question(bad)==null&&!Dns.validResponse(q,response(bad))&&Dns.udpSize(bad)==512,"inconsistent option length "+i);
        }
        Random random=new Random(2002);
        for(int i=0;i<50000;i++){
            byte[] seed=i%2==0?q:edns;
            byte[] candidate=Arrays.copyOf(seed,i%3==0?random.nextInt(seed.length+10):seed.length);
            if(i%5!=0&&candidate.length>0)candidate[random.nextInt(candidate.length)]=(byte)random.nextInt();
            ok(Dns.udpSize(candidate)==referenceUdpSize(candidate),"UDP limit differential "+i);
        }
        // Differential against the original semantic response check, including
        // exact questions, provider case changes, malformed records and headers.
        byte[] normal=NetworkTest.answer(q,10), upper=normal.clone();
        for(int p=12;p<Dns.question(q).end-4;p++)if(upper[p]>='a'&&upper[p]<='z')upper[p]-=32;
        ok(Dns.validResponse(q,upper),"case-insensitive question echo");
        Random replies=new Random(518);
        for(int i=0;i<50000;i++){
            byte[] seed=i%3==0?normal:i%3==1?upper:response(options);
            byte[] candidate=Arrays.copyOf(seed,i%7==0?replies.nextInt(seed.length+10):seed.length);
            if(i%5!=0&&candidate.length>0)candidate[replies.nextInt(candidate.length)]=(byte)replies.nextInt(256);
            ok(Dns.validResponse(q,candidate)==referenceResponse(q,candidate),"response differential "+i);
        }
        for(int size:new int[]{17,511,512,513,1232,1233})
            for(int mtu:new int[]{500,512,1452}){
                byte[] candidate=Arrays.copyOf(normal,size);
                for(byte[] request:new byte[][]{q,edns,invalid}){
                    boolean fits=size<=Math.min(mtu,referenceUdpSize(request));
                    ok((Dns.fitUdp(request,Dns.question(q),candidate,mtu)==candidate)==fits,"UDP fit differential");
                }
            }
        System.out.println("Audit DNS envelope: "+checks+" assertions OK");
    }
    private static boolean referenceResponse(byte[] q,byte[] r){
        Dns.Question a=Dns.question(q);
        if(a==null||r==null||r.length<17||r.length>65535||Dns.u16(q,0)!=Dns.u16(r,0)||(r[2]&0x80)==0||(r[2]&0x78)!=0)return false;
        byte[] question=r.clone();question[2]&=1;
        Dns.Question b=Dns.question(question);
        return b!=null&&a.name.equals(b.name)&&Dns.u16(q,a.end-4)==Dns.u16(r,b.end-4)&&Dns.u16(q,a.end-2)==Dns.u16(r,b.end-2);
    }
    private static byte[] opt(byte[] q,byte[] data){
        byte[] r=Arrays.copyOf(q,q.length+11+data.length);Dns.put(r,10,1);
        Dns.put(r,q.length+1,41);Dns.put(r,q.length+3,1232);Dns.put(r,q.length+9,data.length);
        System.arraycopy(data,0,r,q.length+11,data.length);return r;
    }
    private static byte[] response(byte[] message){byte[] r=message.clone();r[2]=(byte)0x81;r[3]=(byte)0x80;return r;}
    private static void rejectOpt(byte[] q,byte[] bad,String name){
        ok(Dns.question(bad)==null,name+" query");
        ok(!Dns.validResponse(q,response(bad)),name+" response");
        ok(Dns.udpSize(bad)==512,name+" UDP limit");
    }
    private static int referenceUdpSize(byte[] q){
        Dns.Question a=Dns.question(q);if(a==null||Dns.u16(q,6)!=0||Dns.u16(q,8)!=0||Dns.u16(q,10)!=1)return 512;
        int p=a.end;if(p+11>q.length||q[p]!=0||Dns.u16(q,p+1)!=41)return 512;
        int len=Dns.u16(q,p+9);if(p+11+len!=q.length)return 512;
        return Math.max(512,Dns.u16(q,p+3));
    }
}
