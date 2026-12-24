package fr.bloquepub.app;
import java.io.*;
import java.net.SocketTimeoutException;
import java.util.*;
import java.util.concurrent.atomic.*;

/** A dead first service must cost once, not at every name; names of the home network stay at home. */
public final class ContinuityTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("Continuity #"+(checks+1));checks++;}
    public static void main(String[] a)throws Exception{
        byte[] q=NetworkTest.query(),good=NetworkTest.answer(q,10);
        for(Net.DnsProfile p:new Net.DnsProfile[]{Net.DnsProfile.STANDARD,Net.DnsProfile.PROTECTIVE_CANDIDATE}){
            AtomicLong time=new AtomicLong();Net.RouteHealth h=new Net.RouteHealth(time::get);
            boolean[] down={true,false};List<Integer> calls=new ArrayList<>();
            Net.DnsExchange x=(url,query,b)->{int i=url.contains("cloudflare")?0:1;calls.add(i);if(down[i]){time.addAndGet(4_000_000_000L);throw new SocketTimeoutException();}time.addAndGet(20_000_000L);return good;};
            // Two names pay the wait, the next ones go straight to the second service.
            for(int i=0;i<2;i++){calls.clear();ok(ask(q,p,time,x,h)==good);ok(calls.equals(Arrays.asList(0,1)));}
            long before=time.get();
            for(int i=0;i<100;i++){calls.clear();ok(ask(q,p,time,x,h)==good);ok(calls.equals(Collections.singletonList(1)));}
            ok(time.get()-before==100*20_000_000L);
            // After the rest one single name tries the first service; a failure starts a new rest.
            time.addAndGet(Net.RouteHealth.REST_NANOS);
            calls.clear();ask(q,p,time,x,h);ok(calls.equals(Arrays.asList(0,1)));
            calls.clear();ask(q,p,time,x,h);ok(calls.equals(Collections.singletonList(1)));
            // Recovery is final at the first answer.
            down[0]=false;time.addAndGet(Net.RouteHealth.REST_NANOS);
            for(int i=0;i<5;i++){calls.clear();ask(q,p,time,x,h);ok(calls.equals(Collections.singletonList(0)));}
            // Second service first but dead: the first one is still tried within the same query.
            down[0]=true;ask(q,p,time,x,h);ask(q,p,time,x,h);down[0]=false;down[1]=true;
            calls.clear();ok(ask(q,p,time,x,h)==good);ok(calls.equals(Arrays.asList(1,0)));
            calls.clear();ask(q,p,time,x,h);ok(calls.equals(Collections.singletonList(0)));
            // No network at all accuses nobody.
            down[0]=true;
            for(int i=0;i<6;i++){calls.clear();try{ask(q,p,time,x,h);ok(false);}catch(IOException expected){ok(calls.equals(Arrays.asList(0,1)));}}
            down[0]=down[1]=false;calls.clear();ask(q,p,time,x,h);ok(calls.equals(Collections.singletonList(0)));
            // A change of network forgets the outage.
            down[0]=true;ask(q,p,time,x,h);ask(q,p,time,x,h);h.reset();down[0]=false;
            calls.clear();ask(q,p,time,x,h);ok(calls.equals(Collections.singletonList(0)));
        }
        // A refusal by the protective second service is a decision: the first one is not asked for another opinion.
        AtomicLong time=new AtomicLong();Net.RouteHealth h=new Net.RouteHealth(time::get);h.firstMissed();h.firstMissed();
        List<String> asked=new ArrayList<>();byte[] refusal=Dns.error(q,Dns.question(q),3);
        ok(Net.resolveProfile(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,new Net.Budget(8000,time::get),(u,b,c)->{asked.add(u);return refusal;},h)==refusal);
        ok(asked.size()==1&&asked.get(0).contains("cleanbrowsing"));

        for(String n:new String[]{"livebox","livebox.home","nas.lan","imprimante.local","routeur.home.arpa","home.arpa","srv.internal","a.b.corp","1.1.168.192.in-addr.arpa","4.3.2.10.in-addr.arpa","pc.localdomain"})ok(LocalNames.contains(n));
        for(String n:new String[]{"","example.com","home.com","myhome","x.myhome.fr","local.fr","corp.example","lan.example.org","internal.google.com","googlehome.fr","1.1.1.1.in-addr.arpa","evilhome.arpa.com","notlan.xlan","a.router.box"})ok(!LocalNames.contains(n)||n.indexOf('.')<0&&!n.isEmpty());
        ok(!LocalNames.contains(null));

        // A name of the home network never reaches the public services, is not cached and proves nothing about their health.
        AtomicInteger out=new AtomicInteger(),near=new AtomicInteger();byte[] home=query("livebox.home"),pub=query("example.com");
        Resolver r=new Resolver(b->{out.incrementAndGet();throw new SocketTimeoutException();},time::get);
        r.nearby(b->{near.incrementAndGet();return Dns.error(b,Dns.question(b),0);});
        for(int i=0;i<3;i++)try{r.resolve(pub);ok(false);}catch(IOException e){ok(!r.isHealthy());}
        ok(out.get()==3);
        for(int i=0;i<4;i++)ok((r.resolve(home)[3]&15)==0);
        ok(near.get()==4&&out.get()==3&&!r.isHealthy());
        r.nearby(b->{throw new IOException();});try{r.resolve(home);ok(false);}catch(IOException e){ok(out.get()==3);}
        r.nearby(b->{byte[] w=Dns.error(b,Dns.question(b),0);w[0]^=1;return w;});try{r.resolve(home);ok(false);}catch(IOException e){ok(true);}
        // The change of network reaches the route memory.
        AtomicInteger told=new AtomicInteger();
        new Resolver(new Resolver.Upstream(){public byte[] resolve(byte[] b){return null;}public void networkChanged(){told.incrementAndGet();}},time::get).networkChanged();ok(told.get()==1);
        System.out.println("PASS continuity: "+checks);
    }
    static byte[] ask(byte[] q,Net.DnsProfile p,AtomicLong t,Net.DnsExchange x,Net.RouteHealth h)throws IOException{return Net.resolveProfile(q,p,new Net.Budget(8000,t::get),x,h);}
    static byte[] query(String name)throws IOException{
        ByteArrayOutputStream o=new ByteArrayOutputStream();o.write(new byte[]{12,34,1,0,0,1,0,0,0,0,0,0});
        for(String l:name.split("\\.")){o.write(l.length());o.write(l.getBytes("US-ASCII"));}
        o.write(new byte[]{0,0,1,0,1});return o.toByteArray();
    }
}
