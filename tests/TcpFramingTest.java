package fr.pepouz.app;
import java.io.*;
import java.util.*;
public final class TcpFramingTest {
 static int checks;
 static void ok(boolean b){if(!b)throw new AssertionError("TCP/IPv6 "+(checks+1));checks++;}
 static void reject(TcpDnsFraming f,byte[] b)throws Exception{try{f.feed(b,0,b.length,x->{});throw new AssertionError("expected rejection");}catch(IOException e){ok(true);}}
 static byte[] ipv6(byte[] q,int ext){byte[] b=new byte[56+q.length];b[0]=0x60;Dns.put(b,4,b.length-40);b[6]=(byte)ext;b[7]=64;System.arraycopy(Packet.SERVER6,0,b,8,16);b[23]=1;System.arraycopy(Packet.SERVER6,0,b,24,16);b[40]=17;Dns.put(b,48,1234);Dns.put(b,50,53);Dns.put(b,52,8+q.length);System.arraycopy(q,0,b,56,q.length);int sum=17+8+q.length;for(int i=8;i<40;i+=2)sum+=Dns.u16(b,i);int checksum=Packet.checksum(b,48,8+q.length,sum);Dns.put(b,54,checksum==0?65535:checksum);return b;}
 public static void main(String[] args)throws Exception{
 byte[] q=NetworkTest.query(),frame=TcpDnsFraming.encode(q);ok(Dns.u16(frame,0)==q.length);
 for(int split=0;split<=frame.length;split++){TcpDnsFraming f=new TcpDnsFraming(65535);List<byte[]> got=new ArrayList<>();f.feed(frame,0,split,got::add);f.feed(frame,split,frame.length-split,got::add);f.endOfStream();ok(got.size()==1&&Arrays.equals(got.get(0),q));}
 TcpDnsFraming f=new TcpDnsFraming(65535);List<byte[]> got=new ArrayList<>();byte[] both=new byte[frame.length*2];System.arraycopy(frame,0,both,0,frame.length);System.arraycopy(frame,0,both,frame.length,frame.length);f.feed(both,0,both.length,got::add);ok(got.size()==2);ok(f.atBoundary());
 byte[] large=new byte[65535];byte[] encoded=TcpDnsFraming.encode(large);f.feed(encoded,0,encoded.length,got::add);ok(Arrays.equals(got.get(2),large));
 reject(new TcpDnsFraming(65535),new byte[]{0,0});reject(new TcpDnsFraming(65535),new byte[]{0,11});reject(new TcpDnsFraming(512),new byte[]{2,1});TcpDnsFraming incomplete=new TcpDnsFraming(65535);incomplete.feed(frame,0,1,x->{});try{incomplete.endOfStream();throw new AssertionError();}catch(IOException e){ok(true);}reject(incomplete,frame);
 TcpDnsFraming broken=new TcpDnsFraming(65535);try{broken.feed(frame,0,frame.length,x->{throw new IOException();});throw new AssertionError();}catch(IOException e){ok(true);}reject(broken,frame);
 byte[] opt=ipv6(q,0);ok(Packet.parse(opt,opt.length)!=null);opt[42]=2;ok(Packet.parse(opt,opt.length)==null);opt[42]=1;opt[43]=4;ok(Packet.parse(opt,opt.length)!=null);opt[44]=1;ok(Packet.parse(opt,opt.length)==null);opt[44]=0;opt[41]=100;ok(Packet.parse(opt,opt.length)==null);
 byte[] dest=ipv6(q,60);ok(Packet.parse(dest,dest.length)!=null);byte[] frag=ipv6(q,44);ok(Packet.parse(frag,frag.length)!=null);frag[43]=1;ok(Packet.parse(frag,frag.length)==null);frag[43]=8;ok(Packet.parse(frag,frag.length)==null);ok(Packet.parse(ipv6(q,43),56+q.length)==null);
 Random random=new Random(132);for(int i=0;i<20000;i++){byte[] data=new byte[random.nextInt(128)];random.nextBytes(data);TcpDnsFraming decoder=new TcpDnsFraming(4096);try{decoder.feed(data,0,data.length,x->{});decoder.endOfStream();}catch(IOException expected){}byte[] packet=ipv6(q,random.nextBoolean()?0:60);for(int j=40;j<48;j++)packet[j]=(byte)random.nextInt(256);Packet.parse(packet,packet.length);}ok(true);
 System.out.println(checks+" assertions TCP framing/IPv6 OK; 20000 flux et 20000 paquets IPv6 mutés");
 }
}
