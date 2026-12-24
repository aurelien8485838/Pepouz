package fr.pepouz.app;
import java.util.Arrays;
/** UDP DNS packets on the two virtual resolver addresses, without IP fragmentation. */
public final class Packet {
    static final int MTU = 1500;
    static final int BAD_HEADER = -1, FRAGMENT = -2;
    public static final byte[] SERVER={10,(byte)231,0,2};
    public static final byte[] SERVER6={(byte)0xfd,0x42,0x42,0x50,0,0,0,0,0,0,0,0,0,0,0,2};
    public final byte[] source,query; public final int port; public final boolean ipv6;
    private Packet(byte[] s,int p,byte[] q,boolean v){source=s;port=p;query=q;ipv6=v;}
    public static Packet parse(byte[] b,int n){
        if(b==null||n<28||n>b.length||n>MTU)return null;
        int v=(b[0]&255)>>>4,h,total,src,dst;byte[] server;
        if(v==4){h=(b[0]&15)*4;total=Dns.u16(b,2);src=12;dst=16;server=SERVER;
            if(h<20||h+8>n||b[9]!=17||(Dns.u16(b,6)&0xbfff)!=0||checksum(b,0,h,0)!=0)return null;
        }else if(v==6){if(n<48)return null;h=40;total=40+Dns.u16(b,4);src=8;dst=24;server=SERVER6;
            if(total!=n)return null;
            h=ipv6Transport(b,n,17);if(h<0)return null;
        }
        else return null;
        if(total!=n||total<h+8)return null;
        for(int i=0;i<server.length;i++)if(b[dst+i]!=server[i]||b[src+i]!=(i==server.length-1?(byte)1:server[i]))return null;
        int len=Dns.u16(b,h+4);if(Dns.u16(b,h)==0||Dns.u16(b,h+2)!=53||len<8||h+len!=total)return null;
        // IPv4 permits an omitted UDP checksum. IPv6 requires a valid checksum.
        int udpChecksum = Dns.u16(b, h + 6);
        if (udpChecksum == 0) {
            if (v == 6) return null;
        } else {
            int sum = 17 + len;
            for (int i = src; i < dst + server.length; i += 2) sum += Dns.u16(b, i);
            if (checksum(b, h, len, sum) != 0) return null;
        }
        return new Packet(Arrays.copyOfRange(b,src,src+server.length),Dns.u16(b,h),Arrays.copyOfRange(b,h+8,h+len),v==6);
    }
    /** Only padding options and atomic fragments. No routing, security headers,
     * unknown options, jumbograms or reassembly. Negative return means reject.
     * protocol -1 walks the same bounded chain for diagnostics only. */
    static int ipv6Transport(byte[] b,int n,int protocol){
        if(b==null||n<40||n>b.length||n>MTU||(b[0]&0xf0)!=0x60||40+Dns.u16(b,4)!=n)return BAD_HEADER;
        int next=b[6]&255,h=40;boolean fragment=false,dest=false;
        for(int count=0;next!=protocol;count++){
            if(next!=0&&next!=44&&next!=60)return protocol==-1? h:BAD_HEADER;
            if(count>=3||h+8>n)return BAD_HEADER;
            int following=b[h]&255;
            if(next==44){
                if(fragment||dest||b[h+1]!=0)return BAD_HEADER;
                int field=Dns.u16(b,h+2);
                if((field&6)!=0)return BAD_HEADER;
                if((field&0xfff9)!=0)return FRAGMENT;
                fragment=true;h+=8;
            }else{
                if(next==0&&h!=40||next==60&&dest)return BAD_HEADER;
                if(next==60)dest=true;
                int end=h+8*((b[h+1]&255)+1);if(end>n)return BAD_HEADER;
                int pos=h+2;while(pos<end){int kind=b[pos++]&255;if(kind==0)continue;if(kind!=1||pos>=end)return BAD_HEADER;int size=b[pos++]&255;if(size>end-pos)return BAD_HEADER;for(int j=0;j<size;j++)if(b[pos+j]!=0)return BAD_HEADER;pos+=size;}h=end;
            }
            next=following;
        }
        return h;
    }
    public int maxDnsSize(){return MTU-(ipv6?48:28);}
    public byte[] response(byte[] dns){
        if(dns.length>maxDnsSize())throw new IllegalArgumentException("MTU");
        int h=ipv6?40:20,len=8+dns.length;byte[] b=new byte[h+len];int sum=17+len;
        if(ipv6){b[0]=0x60;Dns.put(b,4,len);b[6]=17;b[7]=64;System.arraycopy(SERVER6,0,b,8,16);System.arraycopy(source,0,b,24,16);for(int i=8;i<40;i+=2)sum+=Dns.u16(b,i);}
        else{b[0]=0x45;Dns.put(b,2,b.length);b[8]=64;b[9]=17;System.arraycopy(SERVER,0,b,12,4);System.arraycopy(source,0,b,16,4);Dns.put(b,10,checksum(b,0,20,0));for(int i=12;i<20;i+=2)sum+=Dns.u16(b,i);}
        Dns.put(b,h,53);Dns.put(b,h+2,port);Dns.put(b,h+4,len);System.arraycopy(dns,0,b,h+8,dns.length);
        int c=checksum(b,h,len,sum);Dns.put(b,h+6,c==0?65535:c);return b;
    }
    public static int checksum(byte[] b,int off,int len,int sum){
        // Keep the short-packet loop; for longer packets handle the odd tail once.
        if(len<=64){
            for(int i=0;i<len;i+=2)sum+=((b[off+i]&255)<<8)|(i+1<len?b[off+i+1]&255:0);
        }else{
            int even=len&~1;
            for(int i=0;i<even;i+=2)sum+=((b[off+i]&255)<<8)|(b[off+i+1]&255);
            if((len&1)!=0)sum+=(b[off+even]&255)<<8;
        }
        while((sum>>>16)!=0)sum=(sum&65535)+(sum>>>16);
        return (~sum)&65535;
    }
}
