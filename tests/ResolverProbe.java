package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

/** Qualification only, never in the application: the real resolver code against the real services.
 * Arguments: threat list, popular list. Only totals are printed, never a name taken from these lists. */
public final class ResolverProbe {
    private static byte[] query(String name,int type,int cls,int id){
        ByteArrayOutputStream o=new ByteArrayOutputStream();o.write(id>>8);o.write(id);o.write(1);o.write(0);o.write(0);o.write(1);for(int i=0;i<6;i++)o.write(0);
        for(String l:name.split("\\.")){o.write(l.length());byte[] b=l.getBytes(StandardCharsets.US_ASCII);o.write(b,0,b.length);}
        o.write(0);o.write(type>>8);o.write(type);o.write(cls>>8);o.write(cls);return o.toByteArray();
    }
    private static String outcome(byte[] q,Net.DnsProfile profile,boolean secondary){
        try{byte[] r=Net.probeEndpoint(q,profile,secondary);return "rcode"+(r[3]&15);}
        catch(Net.HttpStatusException e){return "HTTP"+e.status;}catch(IOException|RuntimeException e){return e.getClass().getSimpleName()+":"+e.getMessage();}
    }
    /** blocked, resolved, absent or failed. Cloudflare Security answers 0.0.0.0, CleanBrowsing answers that the name does not exist. */
    private static String verdict(String name,Net.DnsProfile profile,boolean secondary){
        try{byte[] q=query(name,1,1,ThreadLocalRandom.current().nextInt(65536)),r=Net.probeEndpoint(q,profile,secondary);
            if((r[3]&15)==3)return "absent";if((r[3]&15)!=0)return "echec";
            int p=Dns.question(q).end;boolean any=false;
            for(int i=0;i<Dns.u16(r,6);i++){p=Dns.skipWireName(r,p);int type=Dns.u16(r,p),len=Dns.u16(r,p+8);p+=10;if(type==1&&len==4){any=true;if((r[p]|r[p+1]|r[p+2]|r[p+3])==0)return "bloque";}p+=len;}
            return any?"resolu":"absent";
        }catch(IOException|RuntimeException e){return "echec";}
    }
    private static void corpus(String label,List<String> names)throws Exception{
        ExecutorService pool=Executors.newFixedThreadPool(12);
        try{List<Future<String[]>> f=new ArrayList<>();
            for(String n:names)f.add(pool.submit(()->new String[]{verdict(n,Net.DnsProfile.STANDARD,false),verdict(n,Net.DnsProfile.PROTECTIVE_CANDIDATE,false),verdict(n,Net.DnsProfile.PROTECTIVE_CANDIDATE,true)}));
            Map<String,Integer> count=new TreeMap<>();int alive=0;for(Future<String[]> x:f){String[] v=x.get();if(!v[0].equals("resolu"))continue;alive++;count.merge("cloudflare:"+v[1],1,Integer::sum);count.merge("cleanbrowsing:"+v[2],1,Integer::sum);}
            System.out.println("CORPUS "+label+" noms="+names.size()+" vivants="+alive+" "+count);
        }finally{pool.shutdownNow();}
    }
    private static List<String> read(String file,int limit)throws IOException{
        List<String> all=new ArrayList<>(new LinkedHashSet<>(Files.readAllLines(Paths.get(file))));all.removeIf(n->RuleParser.domain(n)==null);
        if(all.size()>limit){Collections.shuffle(all,new Random(9));all=all.subList(0,limit);}return all;
    }
    public static void main(String[] args)throws Exception{
        String longName="a".repeat(63)+"."+"b".repeat(63)+"."+"c".repeat(63)+".example.com";
        Object[][] odd={{"example.com",1,1},{"example.com",65,1},{"example.com",255,1},{"example.com",252,1},{"example.com",0,1},{"example.com",41,1},{"example.com",65535,1},{"version.bind",16,3},{"example.com",1,254},{"example.com",1,0},{"nxdomain-"+System.nanoTime()+".example.com",1,1},{longName,1,1},{"_test._udp.example.com",33,1},{"dnssec-failed.org",1,1},{"local",1,1},{"wpad.lan",1,1},{"1.1.168.192.in-addr.arpa",12,1}};
        for(Object[] c:odd){byte[] q=query((String)c[0],(int)c[1],(int)c[2],4242);
            System.out.println("CAS type="+c[1]+" classe="+c[2]+" nom="+((String)c[0]).replaceAll("\\d{6,}","N").substring(0,Math.min(28,((String)c[0]).length()))+" | cloudflare-securite="+outcome(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,false)+" cleanbrowsing="+outcome(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,true)+" cloudflare="+outcome(q,Net.DnsProfile.STANDARD,false)+" google="+outcome(q,Net.DnsProfile.STANDARD,true));}
        // Can one odd application switch off name resolution for the whole phone?
        for(Object[] c:odd){byte[] q=query((String)c[0],(int)c[1],(int)c[2],7);
            Resolver r=new Resolver(x->Net.resolveProfile(x,Net.DnsProfile.PROTECTIVE_CANDIDATE,new Net.Budget(8000),Net::exchangeDns),()->System.nanoTime()/1000000);
            for(int i=0;i<3;i++)try{r.resolve(q);}catch(IOException refused){/* counted by the resolver */}
            boolean served=true;try{r.resolve(query("example.org",1,1,9));}catch(IOException stopped){served=false;}
            if(!served)System.out.println("COUPURE_GENERALE apres trois demandes type="+c[1]+" classe="+c[2]);}
        for(int route=0;route<4;route++){long[] ms=new long[60];int failed=0;for(int i=0;i<ms.length;i++){long t=System.nanoTime();if(outcome(query("example.com",1,1,i),route<2?Net.DnsProfile.PROTECTIVE_CANDIDATE:Net.DnsProfile.STANDARD,route%2==1).startsWith("rcode0"))ms[i]=(System.nanoTime()-t)/1000000;else failed++;}
            Arrays.sort(ms);System.out.println("DUREE "+new String[]{"cloudflare-securite","cleanbrowsing","cloudflare","google"}[route]+" mediane_ms="+ms[30]+" p95_ms="+ms[57]+" echecs="+failed+"/60");}
        corpus("menaces",read(args[0],600));corpus("populaires",read(args[1],1000));
    }
}
