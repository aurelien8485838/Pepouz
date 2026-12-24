package fr.pepouz.app;
/** Conservative classification of rejected packets only; no payload or address is retained. */
public enum PacketReason {SIZE,IP_HEADER,IP_FRAGMENT,IPV6_EXTENSION,OTHER_PROTOCOL,UDP_REJECTED,TCP_REJECTED,DNS_INVALID,OTHER;
    public static PacketReason classify(byte[] b,int n){if(b==null||n<1||n>b.length||n>Packet.MTU)return SIZE;int v=(b[0]&255)>>>4,proto;
        if(v==4){if(n<20||(b[0]&15)<5||(b[0]&15)*4>n||Dns.u16(b,2)!=n)return IP_HEADER;if((Dns.u16(b,6)&0x3fff)!=0)return IP_FRAGMENT;if((Dns.u16(b,6)&0x8000)!=0||Packet.checksum(b,0,(b[0]&15)*4,0)!=0)return IP_HEADER;proto=b[9]&255;}
        else if(v==6){if(n<40||40+Dns.u16(b,4)!=n)return IP_HEADER;proto=b[6]&255;if(Packet.ipv6Transport(b,n,-1)==Packet.FRAGMENT)return IP_FRAGMENT;if(proto==0||proto==43||proto==44||proto==50||proto==51||proto==60)return IPV6_EXTENSION;}
        else return IP_HEADER;
        return proto==6?TCP_REJECTED:proto==17?UDP_REJECTED:OTHER_PROTOCOL;
    }
}
