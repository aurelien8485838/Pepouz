package fr.bloquepub.app;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Qualification only, never in the application: which protective service is the best backup? Totals only, never a name. */
public final class BackupProbe {
    static byte[] query(String name,int id){
        ByteArrayOutputStream o=new ByteArrayOutputStream();o.write(id>>8);o.write(id);o.write(1);o.write(0);o.write(0);o.write(1);for(int i=0;i<6;i++)o.write(0);
        for(String l:name.split("\\.")){o.write(l.length());byte[] b=l.getBytes(StandardCharsets.US_ASCII);o.write(b,0,b.length);}
        o.write(0);o.write(0);o.write(1);o.write(0);o.write(1);return o.toByteArray();
    }
    static byte[] tls(String host,byte[] q)throws IOException{
        try(Socket raw=new Socket()){raw.connect(new InetSocketAddress(host,853),3000);raw.setSoTimeout(4000);
            try(SSLSocket s=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,host,853,true)){
                SSLParameters p=s.getSSLParameters();p.setEndpointIdentificationAlgorithm("HTTPS");s.setSSLParameters(p);s.startHandshake();
                DataOutputStream out=new DataOutputStream(s.getOutputStream());byte[] frame=TcpDnsFraming.encode(q);out.write(frame);out.flush();
                DataInputStream in=new DataInputStream(s.getInputStream());byte[] r=new byte[in.readUnsignedShort()];in.readFully(r);return r;}}
    }
    static final String[] SERVICES={"https://cloudflare-dns.com/dns-query","https://security.cloudflare-dns.com/dns-query","https://doh.cleanbrowsing.org/doh/security-filter/","https://protective.joindns4.eu/dns-query","tls:protective.joindns4.eu","https://freedns.controld.com/p1","tls:security.cloudflare-dns.com"};
    static byte[] ask(String service,byte[] q)throws IOException{
        byte[] r=service.startsWith("tls:")?tls(service.substring(4),q):Net.exchangeDns(service,q,new Net.Budget(6000));
        if(!Dns.validResponse(q,r))throw new IOException("invalid");return r;
    }
    static String verdict(String service,String name){
        for(int attempt=0;;attempt++)try{byte[] q=query(name,ThreadLocalRandom.current().nextInt(65536)),r=ask(service,q);int code=r[3]&15;if(code==3)return "absent";if(code!=0)return "rcode"+code;
            int p=Dns.question(q).end;for(int i=0;i<Dns.u16(r,6);i++){p=Dns.skipWireName(r,p);int type=Dns.u16(r,p),len=Dns.u16(r,p+8);p+=10;if(type==1&&len==4)return (r[p]&255)+"."+(r[p+1]&255)+"."+(r[p+2]&255)+"."+(r[p+3]&255);p+=len;}return "absent";
        }catch(IOException|RuntimeException e){if(attempt==1)return "echec:"+e.getClass().getSimpleName()+(e instanceof Net.HttpStatusException?((Net.HttpStatusException)e).status:"");}
    }
    static void corpus(String label,List<String> names)throws Exception{
        ExecutorService pool=Executors.newFixedThreadPool(8);try{
            List<Future<String[]>> f=new ArrayList<>();for(String n:names)f.add(pool.submit(()->{String[] v=new String[SERVICES.length];for(int i=0;i<v.length;i++)v[i]=verdict(SERVICES[i],n);return v;}));
            List<String[]> rows=new ArrayList<>();for(Future<String[]> x:f)rows.add(x.get());
            for(int s=0;s<SERVICES.length;s++){Map<String,Integer> seen=new HashMap<>();int alive=0,absent=0,failed=0,zero=0;
                for(String[] v:rows){if(!Character.isDigit(v[0].charAt(0)))continue;alive++;if(v[s].equals("absent"))absent++;else if(!Character.isDigit(v[s].charAt(0)))failed++;else if(v[s].equals("0.0.0.0"))zero++;else if(!v[s].equals(v[0]))seen.merge(v[s],1,Integer::sum);}
                // An address given for many unrelated names, and different from the ordinary answer, is the block page of the service.
                List<Map.Entry<String,Integer>> top=new ArrayList<>(seen.entrySet());top.sort((a,b)->b.getValue()-a.getValue());
                System.out.println("SECOURS "+label+" "+SERVICES[s]+" vivants="+alive+" absent="+absent+" zero="+zero+" echec="+failed+" adresses-repetees="+top.subList(0,Math.min(3,top.size())));}
            Map<String,Integer> why=new TreeMap<>();for(String[] v:rows)for(int s=0;s<v.length;s++)if(v[s].startsWith("echec")||v[s].startsWith("rcode"))why.merge(SERVICES[s]+" "+v[s],1,Integer::sum);System.out.println("ECHECS "+label+" "+why);
        }finally{pool.shutdownNow();}
    }
    static List<String> read(String file,int limit)throws IOException{List<String> all=new ArrayList<>(new LinkedHashSet<>(Files.readAllLines(Paths.get(file))));all.removeIf(n->RuleParser.domain(n)==null);if(all.size()>limit){Collections.shuffle(all,new Random(5));all=all.subList(0,limit);}return all;}
    public static void main(String[] a)throws Exception{
        for(String s:SERVICES){long[] ms=new long[15];int bad=0;for(int i=0;i<15;i++){long t=System.nanoTime();try{ask(s,query("example.com",i));}catch(IOException e){bad++;}ms[i]=(System.nanoTime()-t)/1000000;}Arrays.sort(ms);System.out.println("DUREE "+s+" mediane_ms="+ms[7]+" max_ms="+ms[14]+" echecs="+bad+"/15");}
        for(int i=0;i+1<a.length;i+=2)corpus(a[i],read(a[i+1],a[i].equals("populaires")?700:500));
    }
}
