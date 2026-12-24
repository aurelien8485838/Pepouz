package fr.pepouz.app;

import java.util.Arrays;
import java.util.Random;

/** Deterministic, offline tests: no sockets, TUN or user traffic. */
public final class PacketRobustnessTest {
    private static int checks;
    private static void ok(boolean value){if(!value)throw new AssertionError("IP robustness #"+(checks+1));checks++;}
    private static byte[] packet(int family,int protocol) {
        return protocol==17?SelfTest.packet(family,MultiTcpTest.query(42)):MultiTcpTest.packet(family);
    }
    private static boolean accepted(byte[] b,int n,int family,int protocol) {
        return protocol==17?Packet.parse(b,n)!=null:TcpIpPacket.family(b,n)==family;
    }
    private static void ipv4Checksum(byte[] b) {
        Dns.put(b,10,0);Dns.put(b,10,Packet.checksum(b,0,20,0));
    }
    // Independent checksum oracle: fold once per word, including odd final octet.
    private static int referenceChecksum(byte[] b,int offset,int size,int sum){
        long acc=sum;for(int i=0;i<size;i+=2){acc+=(b[offset+i]&255)*256L+(i+1<size?b[offset+i+1]&255:0);acc=(acc&65535)+(acc>>>16);}while(acc>65535)acc=(acc&65535)+(acc>>>16);return (int)(65535-acc);
    }
    private static int pseudo(byte[] b,int family,int protocol,int len){
        int sum=protocol+len;for(int i=family==4?12:8;i<(family==4?20:40);i+=2)sum+=((b[i]&255)<<8)|(b[i+1]&255);return sum;
    }
    private static void fixTransport(byte[] b,int family,int protocol,int h){
        int offset=h+(protocol==17?6:16);Dns.put(b,offset,0);
        int c=referenceChecksum(b,h,b.length-h,pseudo(b,family,protocol,b.length-h));Dns.put(b,offset,protocol==17&&c==0?65535:c);
    }
    public static void main(String[] args) {
        for(int protocol:new int[]{17,6})for(int family:new int[]{4,6}){
            byte[] base=packet(family,protocol);int h=family==4?20:40;
            ok(accepted(base,base.length,family,protocol));
            // Every truncated prefix and an oversized read length must be rejected.
            for(int n=-1;n<base.length;n++)ok(!accepted(base,n,family,protocol));
            ok(!accepted(base,base.length+1,family,protocol));ok(!accepted(null,base.length,family,protocol));
            byte[] bad=base.clone();bad[bad.length-1]^=1;ok(!accepted(bad,bad.length,family,protocol));
            bad=base.clone();bad[family==4?15:23]=3;fixTransport(bad,family,protocol,h);if(family==4)ipv4Checksum(bad);ok(!accepted(bad,bad.length,family,protocol));
            bad=base.clone();Dns.put(bad,h+2,54);fixTransport(bad,family,protocol,h);ok(!accepted(bad,bad.length,family,protocol));
            bad=base.clone();Dns.put(bad,h,0);fixTransport(bad,family,protocol,h);ok(!accepted(bad,bad.length,family,protocol));
            if(family==4){
                bad=base.clone();bad[10]^=1;ok(!accepted(bad,bad.length,family,protocol));
                for(int flags:new int[]{0,0x4000,0x8000,0x2000,1,0x2001,0x4001,0x3fff}){
                    bad=base.clone();Dns.put(bad,6,flags);ipv4Checksum(bad);ok(accepted(bad,bad.length,family,protocol)==(flags==0||flags==0x4000));
                    if((flags&0x3fff)!=0)ok(PacketReason.classify(bad,bad.length)==PacketReason.IP_FRAGMENT);
                }
                // Do not reject valid IPv4 UDP options simply because TCP is stricter.
                byte[] options=new byte[base.length+4];System.arraycopy(base,0,options,0,20);System.arraycopy(base,20,options,24,base.length-20);
                options[0]=0x46;Dns.put(options,2,options.length);Dns.put(options,10,0);Dns.put(options,10,referenceChecksum(options,0,24,0));
                ok(accepted(options,options.length,family,protocol)==(protocol==17));
            }else{
                for(int[] chain:new int[][]{{44},{0,44},{44,60},{0,44,60}}){
                    byte[] extended=Ipv6ExtensionTest.extend(base,chain);int frag=chain[0]==44?40:48;
                    ok(accepted(extended,extended.length,family,protocol));
                    for(int field:new int[]{1,8,9,0xfff8,0xfff9,2,4,6}){
                        bad=extended.clone();Dns.put(bad,frag+2,field);ok(!accepted(bad,bad.length,family,protocol));
                        ok(PacketReason.classify(bad,bad.length)==((field&6)==0?PacketReason.IP_FRAGMENT:PacketReason.IPV6_EXTENSION));
                    }
                }
                for(int[] chain:new int[][]{{43},{60,44},{44,44},{0,0},{60,60}}){bad=Ipv6ExtensionTest.extend(base,chain);ok(!accepted(bad,bad.length,family,protocol));}
            }
            if(protocol==17){
                bad=base.clone();Dns.put(bad,h+6,0);ok(accepted(bad,bad.length,family,protocol)==(family==4));
                bad=base.clone();Dns.put(bad,h+4,7);fixTransport(bad,family,protocol,h);ok(!accepted(bad,bad.length,family,protocol));
                int max=family==4?1472:1452;
                bad=SelfTest.packet(family,new byte[max]);ok(accepted(bad,bad.length,family,protocol));
                bad=SelfTest.packet(family,new byte[max+1]);ok(!accepted(bad,bad.length,family,protocol));
            }
        }
        // Arbitrary slices, odd tails, and pseudo-header seeds independent of packet construction.
        Random slices=new Random(143);
        byte[] backing=new byte[1536];
        for(int i=0;i<20000;i++){
            slices.nextBytes(backing);
            int off=slices.nextInt(36),len=slices.nextInt(1501),seed=slices.nextInt(17*65536);
            ok(Packet.checksum(backing,off,len,seed)==referenceChecksum(backing,off,len,seed));
        }
        Random r=new Random(162);
        for(int i=0;i<20000;i++){
            int family=r.nextBoolean()?4:6,h=family==4?20:40;
            byte[] payload=new byte[r.nextInt(1501-h-8)];r.nextBytes(payload);
            byte[] b=SelfTest.packet(family,payload);
            int expected=referenceChecksum(b,h,b.length-h,pseudo(b,family,17,b.length-h));
            ok(expected==0&&Packet.checksum(b,h,b.length-h,pseudo(b,family,17,b.length-h))==expected);
            Packet parsed=Packet.parse(b,b.length);ok(parsed!=null&&Arrays.equals(parsed.query,payload));
            int bit=h+r.nextInt(b.length-h);b[bit]^=1<<r.nextInt(8);
            // A corrupted checksum field could turn into zero on IPv4 (legal absence).
            if(family==4&&Dns.u16(b,h+6)==0)ok(Packet.parse(b,b.length)!=null);else ok(Packet.parse(b,b.length)==null);
            byte[] arbitrary=new byte[r.nextInt(1601)];r.nextBytes(arbitrary);int n=r.nextInt(arbitrary.length+3)-1;
            Packet p=Packet.parse(arbitrary,n);int tcp=TcpIpPacket.family(arbitrary,n);ok(p==null||tcp==0);ok(PacketReason.classify(arbitrary,n)!=null);
        }
        System.out.println("VPN packet robustness: "+checks+" assertions OK; 20000 differential checksum cases and 20000 random IP inputs");
    }
}
