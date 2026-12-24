package fr.pepouz.app;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
public final class Ipv6ExtensionTest {
 static int checks;
 static void ok(boolean b){checks++;if(!b)throw new AssertionError("IPv6 check "+checks);}
 static byte[] extend(byte[] base,int... headers){byte[] b=new byte[base.length+8*headers.length];System.arraycopy(base,0,b,0,40);Dns.put(b,4,b.length-40);b[6]=(byte)(headers.length==0?base[6]:headers[0]);for(int i=0;i<headers.length;i++)b[40+8*i]=(byte)(i+1==headers.length?base[6]:headers[i+1]);System.arraycopy(base,40,b,40+8*headers.length,base.length-40);return b;}
 public static void main(String[] args)throws Exception{
  byte[] base=MultiTcpTest.packet(6);
  for(int[] chain:new int[][]{{},{0},{60},{44},{0,60},{0,44},{44,60},{0,44,60}}){byte[] b=extend(base,chain);ok(TcpIpPacket.family(b,b.length)==6);ok(Arrays.equals(base,TcpIpPacket.normalize(b,b.length,6)));ok(TcpIpPacket.normalize(b,b.length,4)==null);byte[] bad=b.clone();bad[bad.length-1]^=1;ok(TcpIpPacket.family(bad,bad.length)==0);}
  for(int[] chain:new int[][]{{43},{50},{51},{60,0},{44,44},{60,60},{60,44},{0,0},{0,44,60,60}}){byte[] b=extend(base,chain);ok(TcpIpPacket.family(b,b.length)==0);}
  byte[] b=extend(base,44);b[43]=1;ok(TcpIpPacket.family(b,b.length)==0);b[43]=8;ok(TcpIpPacket.family(b,b.length)==0);b=extend(base,60);b[42]=2;ok(TcpIpPacket.family(b,b.length)==0);b[42]=1;b[43]=5;ok(TcpIpPacket.family(b,b.length)==0);b=extend(base,60);b[41]=(byte)255;ok(TcpIpPacket.family(b,b.length)==0);
  byte[] udp=TcpFramingTest.ipv6(MultiTcpTest.query(1),60);ok(Packet.parse(udp,udp.length)!=null);udp[42]=2;ok(Packet.parse(udp,udp.length)==null);
  byte[] incoming=extend(base,0,44,60);CountDownLatch seen=new CountDownLatch(1);AtomicReference<byte[]> actual=new AtomicReference<>();AtomicReference<Throwable> fail=new AtomicReference<>();
  MultiTcpTest.Fake engine=new MultiTcpTest.Fake(){public int offer(byte[] packet){actual.set(packet);seen.countDown();return 1;}};
  TcpVpnWorker w=new TcpVpnWorker(6,engine,Runnable::run,q->q,p->{},()->true,fail::set,()->System.nanoTime()/1000000);
  try{ok(w.offer(incoming,incoming.length));ok(seen.await(3,TimeUnit.SECONDS));ok(Arrays.equals(base,actual.get()));}finally{w.close();}ok(w.awaitStop(3000));ok(fail.get()==null);
  Random random=new Random(155);for(int i=0;i<10000;i++){byte[] p=extend(base,0,44,60);for(int j=40;j<64;j++)if(random.nextBoolean())p[j]=(byte)random.nextInt(256);byte[] normalized=TcpIpPacket.normalize(p,p.length,6);ok(normalized==null||Arrays.equals(normalized,base));}
  System.out.println("IPv6 extension compatibility: "+checks+" assertions OK");
 }
}
