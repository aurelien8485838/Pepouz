package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

/** Seeded offline fuzzing of every parser that reads bytes from another application, the network or a damaged file.
 * Arguments: iterations, seed. The oracle is explicit: a refusal is normal, an unexpected exception or a wrong answer is a defect. */
public final class FuzzCampaign {
    private static Random random;
    private static long checks;
    private static void ok(boolean value,String what,byte[] input){
        checks++;if(!value)throw new AssertionError(what+(input==null?"":" "+hex(input)));
    }
    private static String hex(byte[] b){StringBuilder s=new StringBuilder();for(int i=0;i<Math.min(b.length,700);i++)s.append(String.format("%02x",b[i]&255));return s.toString();}
    private static int below(int n){return random.nextInt(n);}
    private static final int[] EDGES={0,1,2,5,6,11,12,28,41,63,64,127,128,191,192,193,252,253,254,255};
    private static byte[] mutate(byte[] base){
        byte[] b=base.clone();int turns=1+below(6);
        for(int t=0;t<turns&&b.length>0;t++)switch(below(7)){
            case 0:b[below(b.length)]^=(byte)(1<<below(8));break;
            case 1:b[below(b.length)]=(byte)EDGES[below(EDGES.length)];break;
            case 2:b[below(b.length)]=(byte)below(256);break;
            case 3:b=Arrays.copyOf(b,below(b.length+1));break;
            case 4:{byte[] tail=new byte[below(40)];random.nextBytes(tail);b=join(b,tail);break;}
            case 5:{int a=below(b.length),n=below(b.length-a)+1;b=join(Arrays.copyOf(b,a+n),Arrays.copyOfRange(b,a,b.length));break;}
            default:{int a=below(b.length),c=below(b.length),n=Math.min(below(12),b.length-Math.max(a,c));System.arraycopy(b.clone(),a,b,c,n);}
        }
        return b;
    }
    private static byte[] join(byte[]... parts){ByteArrayOutputStream o=new ByteArrayOutputStream();for(byte[] p:parts)o.write(p,0,p.length);return o.toByteArray();}
    private static byte[] u16(int v){return new byte[]{(byte)(v>>8),(byte)v};}
    private static byte[] u32(long v){return new byte[]{(byte)(v>>24),(byte)(v>>16),(byte)(v>>8),(byte)v};}
    private static byte[] wire(String name){ByteArrayOutputStream o=new ByteArrayOutputStream();for(String l:name.split("\\.")){o.write(l.length());byte[] a=l.getBytes(StandardCharsets.US_ASCII);o.write(a,0,a.length);}o.write(0);return o.toByteArray();}
    private static final String[] NAMES={"example.com","ads.tracker.test","safe.example.org","a.b.c.d.e.f.test","xn--caf-dma.fr","blocked.test","x.blocked.test","deep.sub.exact.test","exact.test","fr"};
    private static String name(){return NAMES[below(NAMES.length)];}
    private static byte[] query(String name,int type,boolean edns){
        byte[] q=join(u16(below(65536)),new byte[]{1,0},u16(1),u16(0),u16(0),u16(edns?1:0),wire(name),u16(type),u16(1));
        return edns?join(q,new byte[]{0},u16(41),u16(1232),u32(0),u16(0)):q;
    }
    /** A well-formed answer with a chain of aliases, compressed owners and an address. */
    private static byte[] answer(byte[] q,String... aliases){
        Dns.Question a=Dns.question(q);List<byte[]> records=new ArrayList<>();byte[] owner={(byte)192,12};
        for(String alias:aliases){byte[] target=wire(alias);records.add(join(owner,u16(5),u16(1),u32(1+below(600)),u16(target.length),target));owner=target;}
        records.add(join(owner,u16(1),u16(1),u32(1+below(600)),u16(4),new byte[]{93,(byte)184,(byte)216,34}));
        byte[] head=Arrays.copyOf(q,a.end);head[2]=(byte)0x81;head[3]=(byte)0x80;Dns.put(head,6,records.size());Dns.put(head,8,0);Dns.put(head,10,0);
        for(byte[] r:records)head=join(head,r);return head;
    }
    private static boolean naive(String name,Set<String> rules){for(String n=name;;){if(rules.contains(n))return true;int d=n.indexOf('.');if(d<0)return false;n=n.substring(d+1);}}
    private static boolean hasAddress(byte[] r){return r!=null&&r.length>12&&(r[3]&15)==0&&Dns.u16(r,6)>0;}

    private static void dns()throws Exception{
        byte[] q=query(name(),new int[]{1,28,5,16,65,255,252}[below(7)],below(3)==0),m=below(4)==0?q:mutate(q);
        Dns.Question parsed=Dns.question(m);
        if(parsed!=null){
            ok(parsed.end<=m.length&&parsed.name.length()<=253,"question",m);
            for(int code:new int[]{2,3})ok(Dns.validResponse(m,Dns.error(m,parsed,code)),"refus illisible",m);
            ok(Dns.fitUdp(m,parsed,Dns.error(m,parsed,3),1472).length<=1472,"taille",m);
            ok(Dns.udpSize(m)>=512,"udpSize",m);
        }else ok(!Dns.validResponse(m,m),"reponse sans question",m);
        byte[] good=answer(q,below(2)==0?new String[0]:new String[]{name(),name()}),r=mutate(good);Dns.Question own=Dns.question(q);
        if(Dns.validResponse(q,r,own)){
            // An answer keeps its own case for the question; the application aligns on the validated end of the request.
            try{for(String target:Dns.reachableAliases(r,own))ok(!target.isEmpty()&&target.length()<=253,"alias",r);}catch(IOException refused){checks++;}
            long[] now={0};DnsCache cache=new DnsCache(8,65536,()->now[0]);cache.put(q,r);byte[] again=q.clone();again[0]^=1;byte[] hit=cache.get(again);
            if(hit!=null){ok(Dns.validResponse(again,hit),"cache invalide",r);ok(hit.length==r.length,"cache",r);now[0]=301000;ok(cache.get(again)==null,"cache eternel",r);}
        }
    }
    private static void policy()throws Exception{
        Set<String> deny=new HashSet<>(Arrays.asList("blocked.test","tracker.test")),exact=new HashSet<>(Collections.singleton("exact.test"));
        FilterIndex index=FilterIndex.withExactAdvertising(deny,Collections.emptySet(),exact);Object generation=new Object();
        DnsPolicy.RuleView view=new DnsPolicy.RuleView(){public Object generation(){return generation;}public FilterIndex.Decision decision(String n){return index.decision(n);}};
        String asked=name();byte[] q=query(asked,1,below(2)==0);String[] chain=new String[below(4)];for(int i=0;i<chain.length;i++)chain[i]=name();
        byte[] good=answer(q,chain),sent=below(3)==0?mutate(good):good;
        Resolver resolver=new Resolver(x->sent.clone(),()->0L,()->generation);byte[] result=null;
        try{result=DnsPolicy.resolveCurrent(q,()->view,resolver,new NetworkDiagnostics(),0,()->0L);}catch(IOException refused){checks++;}
        if(naive(asked,deny)||asked.equals("exact.test"))ok(result!=null&&(result[3]&15)==3&&!hasAddress(result),"nom bloque resolu",sent);
        else if(sent==good&&result!=null){boolean bad=false;for(String c:chain)bad|=naive(c,deny)||c.equals("exact.test");
            if(bad)ok(!hasAddress(result),"alias bloque resolu",sent);}
    }
    private static void packets(){
        int family=below(2)==0?4:6;
        byte[] base=below(2)==0?SelfTest.packet(family,query(name(),1,false)):MultiTcpTest.packet(family),m=below(5)==0?base:mutate(base);
        if(m.length>1600)m=Arrays.copyOf(m,1600);
        int n=below(8)==0?below(m.length+40):m.length;
        Packet p=Packet.parse(m,n);PacketReason.classify(m,n);
        if(p!=null){ok(p.port>0&&p.query.length<=1472,"paquet",m);byte[] back=p.response(Arrays.copyOf(p.query,Math.min(p.query.length,p.maxDnsSize())));ok(Packet.checksum(back,0,p.ipv6?0:20,0)==(p.ipv6?65535:0),"somme",m);}
        int f=TcpIpPacket.family(m,n);byte[] plain=TcpIpPacket.normalize(m,n,family);
        ok((plain!=null)==(f==family),"famille",m);if(plain!=null)ok(TcpIpPacket.family(plain,plain.length)==family,"normalisation",m);
    }
    private static void framing()throws Exception{
        List<byte[]> sent=new ArrayList<>(),got=new ArrayList<>();ByteArrayOutputStream all=new ByteArrayOutputStream();
        for(int i=0;i<1+below(4);i++){byte[] q=query(name(),1,below(2)==0);sent.add(q);all.write(TcpDnsFraming.encode(q));}
        byte[] stream=all.toByteArray();boolean damaged=below(3)==0;if(damaged)stream=mutate(stream);
        TcpDnsFraming f=new TcpDnsFraming(65535);int at=0;
        try{while(at<stream.length){int n=Math.min(1+below(30),stream.length-at);f.feed(stream,at,n,got::add);at+=n;}}catch(IOException refused){ok(damaged,"trame saine refusee",stream);return;}
        if(!damaged){ok(got.size()==sent.size()&&f.atBoundary(),"trames",stream);for(int i=0;i<got.size();i++)ok(Arrays.equals(got.get(i),sent.get(i)),"trame",stream);}
    }
    private static final String[] LINES={"||blocked.test^","@@||ok.test^","0.0.0.0 a.test b.test","127.0.0.1\tc.test # x","! note","e:exact.test","s:suffix.test","pepouz:ads:scope:v1","\ufeffz.test","||bad^$third-party","....","a..b","-a.test","1.2.3.4","::1 localhost.test"};
    private static void lists(){
        StringBuilder s=new StringBuilder(below(2)==0?"pepouz:ads:scope:v1\n":"");for(int i=0;i<below(12);i++)s.append(LINES[below(LINES.length)]).append('\n');
        byte[] m=s.toString().getBytes(StandardCharsets.UTF_8);if(below(2)==0&&m.length>0)m=mutate(m);
        try{for(String d:RuleParser.parseBoth(new ByteArrayInputStream(m)).deny)ok(d.equals(RuleParser.domain(d)),"regle non canonique",m);}catch(IOException refused){checks++;}
        try{ScopedAdvertisingFeed.Parsed p=ScopedAdvertisingFeed.parse(new ByteArrayInputStream(m));for(String d:p.exact)ok(d.equals(RuleParser.domain(d)),"regle signee non canonique",m);}catch(IOException refused){checks++;}
        try{SecurityDomainFeed.read(new ByteArrayInputStream(m));}catch(IOException refused){checks++;}
        try{UpdatePolicy.receipt(m);}catch(IOException refused){checks++;}
        DayCounts d=DayCounts.read(new String(m,StandardCharsets.ISO_8859_1),20000);d.record(20000);ok(d.week(20000).length==7,"semaine",m);
        d=DayCounts.read("1|"+random.nextLong()+"|"+random.nextLong()+"|1,2,3,4,5,6,"+random.nextLong(),20000);d.record(20000+below(30)-15);for(long v:d.week(20000+below(30)-15))ok(v>=-1,"compte negatif",null);
        ExceptionInput.validate(new String(m,StandardCharsets.UTF_8));
    }
    private static void index()throws Exception{
        String[] labels={"a","b","c","ab","test","com"};Set<String> deny=new HashSet<>(),allow=new HashSet<>(),exact=new HashSet<>();
        for(int i=0;i<60;i++){String n=labels[below(6)];for(int j=0;j<1+below(3);j++)n=labels[below(6)]+"."+n;(below(4)==0?allow:below(3)==0?exact:deny).add(n);}
        FilterIndex f=FilterIndex.withExactAdvertising(deny,allow,exact);
        for(int i=0;i<40;i++){String n=labels[below(6)];for(int j=0;j<below(5);j++)n=labels[below(6)]+"."+n;boolean want=!naive(n,allow)&&(naive(n,deny)||exact.contains(n));ok(f.blocked(n)==want&&f.blocked(n.toUpperCase(Locale.ROOT)+".")==want,"index "+n,null);}
    }
    private static KeyPair pair;private static byte[] manifest,body;
    private static final String SOURCE="adaway";
    private static void prepareSignature()throws Exception{
        KeyPairGenerator g=KeyPairGenerator.getInstance("RSA");g.initialize(2048);pair=g.generateKeyPair();
        body="pepouz:ads:scope:v1\ne:exact.test\n".getBytes(StandardCharsets.US_ASCII);byte[] digest=MessageDigest.getInstance("SHA-256").digest(body);
        SecurityFeedManifest.Family family=SecurityFeedManifest.Family.ADVERTISING;
        Signature s=Signature.getInstance("SHA256withRSA");s.initSign(pair.getPrivate());s.update(SecurityFeedManifest.canonical(family,SOURCE,4,2000000,body.length,digest));
        manifest=SecurityManifestWire.encode(family,SOURCE,4,2000000,body.length,digest,s.sign());ok(accepted(manifest),"manifeste sain refuse",manifest);
    }
    private static boolean accepted(byte[] wire){
        try{SecurityFeedManifest.Family family=SecurityFeedManifest.Family.ADVERTISING;SecurityManifestWire.Declaration d=SecurityManifestWire.decode(family,wire);
            SecurityFeedManifest.verify(family,SOURCE,pair.getPublic(),3,1000000,d.source,d.sequence,d.expires,d.length,d.digest(),d.signature());return true;
        }catch(IOException refused){return false;}
    }
    private static void signature(){byte[] m=mutate(manifest);ok(Arrays.equals(m,manifest)||!accepted(m),"manifeste altere accepte",m);}
    public static void main(String[] args)throws Exception{
        long iterations=args.length>0?Long.parseLong(args[0]):20000,seed=args.length>1?Long.parseLong(args[1]):20261223;random=new Random(seed);prepareSignature();
        // Every single altered bit of a signed declaration must be refused.
        for(int i=0;i<manifest.length*8;i++){byte[] m=manifest.clone();m[i/8]^=(byte)(1<<(i%8));ok(!accepted(m),"bit "+i,m);}
        long slowest=0;
        for(long i=0;i<iterations;i++){
            long start=System.nanoTime();
            try{dns();packets();framing();lists();if(i%4==0)policy();if(i%20==0)index();if(i%10==0)signature();}
            catch(AssertionError|RuntimeException defect){System.out.println("DEFAUT iteration="+i+" graine="+seed);throw defect;}
            if(i>2000)slowest=Math.max(slowest,System.nanoTime()-start);
        }
        System.out.println("Fuzzing: "+iterations+" tours, "+checks+" controles, graine "+seed+", tour le plus lent "+slowest/1000000+" ms");
    }
}
