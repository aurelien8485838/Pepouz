package fr.pepouz.app;

/** Strict routing gate for DNS-only TCP. Only validated padding and atomic
 * fragment headers may be removed before the native stack. */
public final class TcpIpPacket {
    private TcpIpPacket() {}
    public static int family(byte[] b,int n) {
        if(b==null||n<40||n>b.length||n>Packet.MTU)return 0;
        int v=(b[0]&255)>>>4, h,src,dst; byte[] server;
        if(v==4){h=(b[0]&15)*4;src=12;dst=16;server=Packet.SERVER;
            if(h!=20||Dns.u16(b,2)!=n||b[9]!=6||(Dns.u16(b,6)&0xbfff)!=0||Packet.checksum(b,0,h,0)!=0)return 0;
        }else if(v==6){h=40;src=8;dst=24;server=Packet.SERVER6;
            h=Packet.ipv6Transport(b,n,6);if(h<0)return 0;
        }else return 0;
        if(n<h+20||Dns.u16(b,h)==0||Dns.u16(b,h+2)!=53)return 0;
        int header=((b[h+12]&255)>>>4)*4;if(header<20||h+header>n)return 0;
        int sum=6+n-h;
        for(int i=0;i<server.length;i++){
            if(b[dst+i]!=server[i]||b[src+i]!=(i==server.length-1?(byte)1:server[i]))return 0;
        }
        for(int i=src;i<dst+server.length;i+=2)sum+=Dns.u16(b,i);
        return Packet.checksum(b,h,n-h,sum)==0?v:0;
    }
    /** Returns an owned plain IP packet after checking the original TCP checksum. */
    static byte[] normalize(byte[] b,int n,int expectedFamily){
        if((expectedFamily!=4&&expectedFamily!=6)||family(b,n)!=expectedFamily)return null;
        int h=expectedFamily==6?Packet.ipv6Transport(b,n,6):20;
        if(h<=40)return java.util.Arrays.copyOf(b,n);
        byte[] plain=new byte[40+n-h];System.arraycopy(b,0,plain,0,40);
        plain[6]=6;Dns.put(plain,4,n-h);System.arraycopy(b,h,plain,40,n-h);
        return plain;
    }
}
