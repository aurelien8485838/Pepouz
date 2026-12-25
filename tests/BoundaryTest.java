package fr.pepouz.app;
import java.io.*;
import java.net.SocketTimeoutException;
import java.util.*;
import java.util.concurrent.atomic.*;

/** Exact limits that deliberate errors had crossed without any test noticing. */
public final class BoundaryTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("Boundary #"+(checks+1));checks++;}
    static byte[] ask(int... labels){
        ByteArrayOutputStream o=new ByteArrayOutputStream();o.writeBytes(new byte[]{1,2,1,0,0,1,0,0,0,0,0,0});
        for(int l:labels){o.write(l);for(int i=0;i<l;i++)o.write('a');}
        o.writeBytes(new byte[]{0,0,1,0,1});return o.toByteArray();
    }
    static byte[] with(int c){byte[] q=NetworkTest.query();q[13]=(byte)c;return q;}
    public static void main(String[] a)throws Exception{
        // Names: 63 characters a label, 253 in all, printable ASCII only.
        ok(Dns.question(ask(63,3))!=null);ok(Dns.question(ask(64,3))==null);
        ok(Dns.question(ask(63,63,63,61)).name.length()==253);ok(Dns.question(ask(63,63,63,62))==null);
        ok(Dns.question(with(33))!=null&&Dns.question(with(126))!=null);for(int c:new int[]{0,32,46,127,128,255})ok(Dns.question(with(c))==null);
        ok(Dns.question(with('Z')).name.equals("z.com"));
        // The same limits for a name found inside an answer.
        for(int l:new int[]{63,64}){byte[] w=new byte[l+14];w[12]=(byte)l;Arrays.fill(w,13,l+13,(byte)'a');ok((Dns.skipWireName(w,12)==l+14)==(l==63));}

        // A local refusal: "no such name", valid everywhere, remembered ten seconds by the phone and never by this application.
        for(byte[] ask:new byte[][]{NetworkTest.query(),ask(63,63,63,61),home()}){
            Dns.Question name=Dns.question(ask);byte[] no=Dns.denied(ask,name);int e=name.end;
            ok(Dns.validResponse(ask,no)&&(no[3]&15)==3&&no.length==e+34);ok(Dns.u16(no,6)==0&&Dns.u16(no,8)==1&&Dns.u16(no,10)==0);
            ok(Dns.u16(no,e)==0xc00c&&Dns.u16(no,e+2)==6&&Dns.u16(no,e+4)==1&&DnsCache.u32(no,e+6)==10&&Dns.u16(no,e+10)==22);
            ok(no[e+12]==0&&no[e+13]==0&&DnsCache.u32(no,e+30)==10);ok(Dns.reachableAliases(no,name).isEmpty());
            ok(Dns.fitUdp(ask,name,no,1232)==no);
            DnsCache kept=new DnsCache(8,65536,()->0);kept.put(ask,no);ok(kept.size()==0&&kept.get(ask)==null);
        }

        // An update must raise the internal number, not only the name.
        Set<String> s=Collections.singleton("s");String pkg=UpdatePolicy.OFFICIAL_PACKAGE,d="sha256:"+"a".repeat(64);
        UpdatePolicy.Release r=UpdatePolicy.release("v1.0.1",false,false,UpdatePolicy.NAME,"uploaded",UpdatePolicy.BASE+"v1.0.1/"+UpdatePolicy.NAME,d,10);
        ok(UpdatePolicy.identity(r,pkg,pkg,"1.0.0","1.0.1",50,51,s,s));ok(!UpdatePolicy.identity(r,pkg,pkg,"1.0.0","1.0.1",50,50,s,s));ok(!UpdatePolicy.identity(r,pkg,pkg,"1.0.0","1.0.1",50,49,s,s));ok(!UpdatePolicy.identity(r,pkg,pkg,"1.0.0","1.0.1",0,1,s,s));
        // A file of another length or content is never the announced one.
        File f=File.createTempFile("maj",".bin");f.deleteOnExit();byte[] data=new byte[20000];Arrays.fill(data,(byte)7);java.nio.file.Files.write(f.toPath(),data);
        StringBuilder h=new StringBuilder();for(byte x:java.security.MessageDigest.getInstance("SHA-256").digest(data))h.append(String.format("%02x",x&255));
        ok(UpdatePolicy.matches(f,rel(h.toString(),20000)));ok(!UpdatePolicy.matches(f,rel(h.toString(),19999)));ok(!UpdatePolicy.matches(f,rel(h.toString(),20001)));ok(!UpdatePolicy.matches(f,rel("b".repeat(64),20000)));ok(!UpdatePolicy.matches(f,null));ok(!UpdatePolicy.matches(new File(f.getPath()+".absent"),rel(h.toString(),20000)));

        byte[] q=NetworkTest.query(),good=NetworkTest.answer(q,60);AtomicLong t=new AtomicLong();
        // A cancelled recovery attempt frees its place: the next query must be able to try again.
        int[] mode={0};Resolver x=new Resolver(z->{if(mode[0]==1)throw new SocketTimeoutException();if(mode[0]==2)throw new InterruptedIOException();if(mode[0]==3)Thread.currentThread().interrupt();return good;},t::get);
        for(int kind:new int[]{2,3}){
            x.networkChanged();mode[0]=1;for(int i=0;i<3;i++)try{x.resolve(q);ok(false);}catch(IOException e){ok(true);}
            ok(!x.prolongedOutage());mode[0]=0;try{x.resolve(q);ok(false);}catch(IOException waiting){ok(true);}
            t.addAndGet(5000);mode[0]=kind;try{x.resolve(q);ok(false);}catch(InterruptedIOException cancelled){ok(true);}
            Thread.interrupted();mode[0]=0;ok(Arrays.equals(x.resolve(q),good)&&x.isHealthy());
        }
        // However long the outage, the return of the network is noticed within five seconds, and one attempt at a time is enough.
        for(int outage:new int[]{3,4,5,6,12,200}){
            x.networkChanged();mode[0]=1;int asked=0;
            while(asked<outage){long before=t.get();try{x.resolve(q);}catch(IOException e){}asked++;
                if(asked>=3){int pause=0;while(true){try{x.resolve(q);}catch(IOException e){if(!"Résolveurs temporairement indisponibles".equals(e.getMessage())){asked++;break;}}t.addAndGet(500);pause+=500;if(pause>5000)throw new AssertionError("pause "+pause);}ok(pause>=1000&&pause<=5000);}
                ok(t.get()>=before);}
            mode[0]=0;int waited=0;while(true){try{ok(Arrays.equals(x.resolve(q),good));break;}catch(IOException e){t.addAndGet(500);waited+=500;ok(waited<=5000);}}
            ok(x.isHealthy());
        }
        // "Prolonged" is thirty seconds exactly, and needs three failures.
        x.networkChanged();mode[0]=1;t.set(100000);for(int i=0;i<2;i++)try{x.resolve(q);}catch(IOException e){}
        t.addAndGet(60000);ok(!x.prolongedOutage());try{x.resolve(q);}catch(IOException e){}ok(x.prolongedOutage());
        x.networkChanged();ok(!x.prolongedOutage());for(int i=0;i<3;i++)try{x.resolve(q);}catch(IOException e){}
        t.addAndGet(29999);ok(!x.prolongedOutage());t.addAndGet(1);ok(x.prolongedOutage());

        // Names of the home network follow the same rule: an answer is bound to the rules that allowed the question.
        Object[] rules={new Object()};Resolver near=new Resolver(z->{throw new IOException("public");},t::get,()->rules[0]);
        byte[] box=home();near.nearby(z->NetworkTest.answer(z,60));
        ok(near.resolve(box,rules[0])!=null);ok(near.resolve(box)!=null);
        try{near.resolve(box,new Object());ok(false);}catch(Resolver.RulesChangedException changed){ok(true);}
        System.out.println("PASS boundaries: "+checks);
    }
    static UpdatePolicy.Release rel(String hex,long n)throws IOException{return UpdatePolicy.release("v1.0.1",false,false,UpdatePolicy.NAME,"uploaded",UpdatePolicy.BASE+"v1.0.1/"+UpdatePolicy.NAME,"sha256:"+hex,n);}
    static byte[] home(){ByteArrayOutputStream o=new ByteArrayOutputStream();o.writeBytes(new byte[]{1,2,1,0,0,1,0,0,0,0,0,0,7});o.writeBytes("livebox".getBytes());o.write(4);o.writeBytes("home".getBytes());o.writeBytes(new byte[]{0,0,1,0,1});return o.toByteArray();}
}
