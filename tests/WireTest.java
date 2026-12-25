package fr.pepouz.app;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Bytes as they travel, and limits that deliberate errors crossed unnoticed on 2026-12-25. */
public final class WireTest {
    static int checks;
    static void ok(boolean b){checks++;if(!b)throw new AssertionError("Wire #"+checks);}
    static byte[] hex(String s){s=s.replace(" ","");byte[] b=new byte[s.length()/2];for(int i=0;i<b.length;i++)b[i]=(byte)Integer.parseInt(s.substring(2*i,2*i+2),16);return b;}
    /** Reference sum, written apart from the application: RFC 1071 in 32 bits. */
    static int sum(byte[]... parts){
        long n=0;for(byte[] b:parts)for(int i=0;i<b.length;i+=2)n+=((b[i]&255)<<8)|(i+1<b.length?b[i+1]&255:0);
        while(n>65535)n=(n&65535)+(n>>>16);return (int)n;
    }
    static void refused(Callable<?> c,Class<? extends Throwable> kind)throws Exception{try{c.call();}catch(Throwable t){ok(kind.isInstance(t));return;}ok(false);}
    public static void main(String[] a)throws Exception{
        // The two virtual addresses given to Android; changing one silently would leave the phone without names.
        ok(Arrays.equals(Packet.SERVER,hex("0ae70002")));ok(Arrays.equals(Packet.SERVER6,hex("fd424250000000000000000000000002")));
        byte[] q=NetworkTest.query();Dns.Question name=Dns.question(q);
        for(int family:new int[]{4,6})for(byte[] dns:new byte[][]{Dns.error(q,name,3),Dns.denied(q,name),Arrays.copyOf(Dns.error(q,name,0),name.end+1)}){
            boolean six=family==6;int h=six?40:20,len=8+dns.length;
            byte[] server=six?Packet.SERVER6:Packet.SERVER,phone=server.clone();phone[phone.length-1]=1;
            // The question as Android writes it.
            byte[] udp=new byte[8+q.length];Dns.put(udp,0,40123);Dns.put(udp,2,53);Dns.put(udp,4,udp.length);System.arraycopy(q,0,udp,8,q.length);
            Dns.put(udp,6,~sum(phone,server,new byte[]{0,17,(byte)(udp.length>>8),(byte)udp.length},udp)&65535);
            byte[] ip=new byte[h+udp.length];
            if(six){ip[0]=0x60;Dns.put(ip,4,udp.length);ip[6]=17;ip[7]=64;System.arraycopy(phone,0,ip,8,16);System.arraycopy(server,0,ip,24,16);}
            else{ip[0]=0x45;Dns.put(ip,2,ip.length);ip[8]=64;ip[9]=17;System.arraycopy(phone,0,ip,12,4);System.arraycopy(server,0,ip,16,4);Dns.put(ip,10,~sum(Arrays.copyOf(ip,20))&65535);}
            System.arraycopy(udp,0,ip,h,udp.length);
            Packet p=Packet.parse(ip,ip.length);ok(p!=null&&p.port==40123&&p.ipv6==six&&Arrays.equals(p.query,q));
            byte[] r=p.response(dns);
            // Every field of the answer, then its sums, computed apart.
            ok(r.length==h+len);ok(r[0]==(six?0x60:0x45)&&r[1]==0);
            if(six){ok(Dns.u16(r,2)==0&&Dns.u16(r,4)==len&&r[6]==17&&r[7]==64);ok(Arrays.equals(Arrays.copyOfRange(r,8,24),server)&&Arrays.equals(Arrays.copyOfRange(r,24,40),phone));}
            else{ok(Dns.u16(r,2)==r.length&&DnsCache.u32(r,4)==0&&r[8]==64&&r[9]==17);ok(Arrays.equals(Arrays.copyOfRange(r,12,16),server)&&Arrays.equals(Arrays.copyOfRange(r,16,20),phone));ok(sum(Arrays.copyOf(r,20))==65535);}
            ok(Dns.u16(r,h)==53&&Dns.u16(r,h+2)==40123&&Dns.u16(r,h+4)==len&&Dns.u16(r,h+6)!=0);
            byte[] body=Arrays.copyOfRange(r,h,r.length);ok(sum(server,phone,new byte[]{0,17,(byte)(len>>8),(byte)len},body)==65535);
            ok(Arrays.equals(Arrays.copyOfRange(r,h+8,r.length),dns));
            // Exactly the largest answer fits, one more byte does not.
            ok(p.maxDnsSize()==1500-h-8);ok(p.response(new byte[p.maxDnsSize()]).length==1500);refused(()->p.response(new byte[p.maxDnsSize()+1]),IllegalArgumentException.class);
        }
        // A sum that falls on zero is written 65535 (RFC 768): zero would mean "no sum", which IPv6 refuses.
        {
            byte[] dns=new byte[2];byte[] probe=NetworkTest.query();int zero=0;
            byte[] phone=Packet.SERVER.clone();phone[3]=1;byte[] udp=new byte[8+probe.length];Dns.put(udp,0,5000);Dns.put(udp,2,53);Dns.put(udp,4,udp.length);System.arraycopy(probe,0,udp,8,probe.length);
            byte[] ip=new byte[20+udp.length];ip[0]=0x45;Dns.put(ip,2,ip.length);ip[8]=64;ip[9]=17;System.arraycopy(phone,0,ip,12,4);System.arraycopy(Packet.SERVER,0,ip,16,4);Dns.put(ip,10,~sum(Arrays.copyOf(ip,20))&65535);System.arraycopy(udp,0,ip,20,udp.length);
            Packet p=Packet.parse(ip,ip.length);ok(p!=null);
            for(int v=0;v<65536;v++){Dns.put(dns,0,v);byte[] r=p.response(dns);ok(Dns.u16(r,26)!=0);if(Dns.u16(r,26)==65535)zero++;}
            ok(zero>=1);
        }
        // One answer from the first service erases one miss entirely: the next miss is a first miss again.
        AtomicLong t=new AtomicLong();Net.RouteHealth health=new Net.RouteHealth(t::get);
        health.firstMissed();health.firstAnswered();health.firstMissed();ok(!health.secondFirst());health.firstMissed();ok(health.secondFirst());
        health.reset();health.firstMissed();ok(!health.secondFirst());
        // Names of the user's own network, with and without the final dot.
        for(String n:new String[]{"nas.lan.","livebox.","x.home.arpa."})ok(LocalNames.contains(n));
        for(String n:new String[]{".","","lemonde.fr.","nas.lan.fr."})ok(!LocalNames.contains(n));
        // DNS over TCP: from 12 to the agreed maximum, never beyond.
        for(int bad:new int[]{0,11,65536})refused(()->new TcpDnsFraming(bad),IllegalArgumentException.class);
        new TcpDnsFraming(12);new TcpDnsFraming(65535);
        for(int size:new int[]{0,11,12,40,41}){
            TcpDnsFraming f=new TcpDnsFraming(40);List<byte[]> got=new ArrayList<>();byte[] frame=new byte[2+size];Dns.put(frame,0,size);
            if(size<12||size>40)refused(()->{f.feed(frame,0,frame.length,got::add);return null;},IOException.class);else{f.feed(frame,0,frame.length,got::add);ok(got.size()==1&&got.get(0).length==size);}
        }
        for(int bad:new int[]{11,65536})refused(()->TcpDnsFraming.encode(new byte[bad]),IllegalArgumentException.class);
        refused(()->TcpDnsFraming.encode(null),IllegalArgumentException.class);ok(TcpDnsFraming.encode(new byte[12]).length==14&&TcpDnsFraming.encode(new byte[65535]).length==65537);
        for(int[] bad:new int[][]{{-1,1},{0,-1},{3,1},{0,4}})refused(()->{new TcpDnsFraming(40).feed(new byte[3],bad[0],bad[1],m->{});return null;},IndexOutOfBoundsException.class);
        // TCP packets: too short, or announced longer than what was read.
        ok(TcpIpPacket.family(null,40)==0&&TcpIpPacket.family(new byte[39],39)==0&&TcpIpPacket.family(MultiTcpTest.packet(4),41)==0&&TcpIpPacket.family(MultiTcpTest.packet(4),40)==4);
        // Aliases written far in a long answer: their compressed names point past byte 256.
        ByteArrayOutputStream far=new ByteArrayOutputStream();byte[] start=Dns.error(q,name,0);far.write(start,0,name.end);
        far.write(hex("c00c0010000100000e10012c"));far.write(new byte[300]);
        far.write(hex("c00c0005000100000e100011"));int at=far.size();far.write(hex("03616473 076578616d706c65 036e657400"));
        byte[] second=hex("c0000005000100000e100008 05747261636b c000");Dns.put(second,0,0xc000|at);Dns.put(second,18,0xc000|(at+4));far.write(second);
        byte[] longer=far.toByteArray();Dns.put(longer,6,3);ok(at>256&&Dns.validResponse(q,longer));
        ok(Dns.reachableAliases(longer,name).equals(List.of("ads.example.net","track.example.net")));
        // Kept in memory, an answer ages second by second in its own bytes, high ones included; its end is that of its shortest part.
        long[] now={5000};DnsCache cache=new DnsCache(4,4096,()->now[0]);Dns.put(longer,name.end+6,1);DnsCache.put32(longer,at-6,70000);DnsCache.put32(longer,at+17+6,300);
        cache.put(q,longer);now[0]+=299000;byte[] kept=cache.get(q);
        ok(kept!=null&&DnsCache.u32(kept,at-6)==69701&&DnsCache.u32(kept,at+17+6)==1&&DnsCache.u32(kept,name.end+6)==(1L<<16|0x0e10)-299);
        now[0]+=1000;ok(cache.get(q)==null&&cache.size()==0);
        // Without a declared size an answer over UDP holds 512 bytes, not one more.
        ok(Dns.fitUdp(q,name,Arrays.copyOf(longer,512),1500).length==512);byte[] cut=Dns.fitUdp(q,name,Arrays.copyOf(longer,513),1500);ok(cut.length<513&&(cut[2]&2)!=0);
        // An answer to another question never reaches the application, over TCP either.
        byte[] strange=Dns.error(q,name,0);strange[0]^=1;
        for(byte[] wrong:new byte[][]{strange,null,new byte[0],new byte[70000]}){
            MultiTcpTest.Fake engine=new MultiTcpTest.Fake();engine.state[0]=1;engine.inputs.put(0,TcpDnsFraming.encode(q));byte[] expected=TcpDnsFraming.encode(Dns.error(q,name,2));
            AtomicReference<Throwable> failure=new AtomicReference<>();TcpVpnWorker w=new TcpVpnWorker(4,engine,Runnable::run,x->wrong,b->{},()->true,failure::set,()->System.nanoTime()/1000000);
            try{long end=System.nanoTime()+5_000_000_000L;while((engine.outputs.get(0)==null||engine.outputs.get(0).size()<expected.length)&&System.nanoTime()<end)Thread.sleep(5);ok(Arrays.equals(engine.outputs.get(0).toByteArray(),expected));}
            finally{w.close();ok(w.awaitStop(3000)&&failure.get()==null);}
        }
        System.out.println("WireTest "+checks+" checks");
    }
}
