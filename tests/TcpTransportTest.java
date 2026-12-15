package fr.bloquepub.app;
import java.util.*;
import java.io.*;
import java.util.concurrent.atomic.AtomicLong;
public final class TcpTransportTest {
 static int checks;static void ok(boolean b){checks++;if(!b)throw new AssertionError("check "+checks);}
 static class Fake implements TcpTransportAdapter.Transport{
  Map<Long,ArrayDeque<byte[]>> input=new HashMap<>();Map<Long,ByteArrayOutputStream> output=new HashMap<>();Set<Long> aborted=new HashSet<>();int limit=3;boolean invalid;
  void put(long id,byte[] b){input.computeIfAbsent(id,k->new ArrayDeque<>()).add(b);}
  public byte[] read(long id){ArrayDeque<byte[]> q=input.get(id);return q==null||q.isEmpty()?new byte[0]:q.remove();}
  public int write(long id,byte[] b){if(invalid)return b.length+1;int n=Math.min(limit,b.length);output.computeIfAbsent(id,k->new ByteArrayOutputStream()).write(b,0,n);return n;}
  public void abort(long id){aborted.add(id);}
 }
 public static void main(String[] args){AtomicLong time=new AtomicLong();Fake f=new Fake();Map<Long,byte[]> queries=new HashMap<>();Map<Long,Long> requests=new HashMap<>();TcpTransportAdapter a=new TcpTransportAdapter(f,(c,id,q)->{queries.put(c,q);requests.put(c,id);},time::get);
  byte[] q={1,2,1,0,0,1,0,0,0,0,0,0,1,97,0,0,1,0,1};byte[] frame=TcpDnsFraming.encode(q),r=Dns.error(q,Dns.question(q),3),rf=TcpDnsFraming.encode(r);
  ok(a.opened(1));ok(a.opened(2));ok(!a.opened(1));f.put(1,Arrays.copyOf(frame,1));f.put(2,frame);a.tick();ok(!queries.containsKey(1L));ok(Arrays.equals(q,queries.get(2L)));f.put(1,Arrays.copyOfRange(frame,1,frame.length));a.tick();ok(Arrays.equals(q,queries.get(1L)));ok(a.reply(1,requests.getOrDefault(1L,0L),r));ok(a.reply(2,requests.getOrDefault(2L,0L),r));ok(!a.reply(2,requests.getOrDefault(2L,0L),r));f.limit=0;a.tick();ok(f.output.get(1L).size()==0);f.limit=3;for(int i=0;i<20;i++)a.tick();ok(Arrays.equals(rf,f.output.get(1L).toByteArray()));ok(Arrays.equals(rf,f.output.get(2L).toByteArray()));
  long stale=requests.get(1L);f.put(1,frame);a.tick();ok(!a.reply(1,stale,r));ok(a.reply(1,requests.get(1L),r));a.closed(1);ok(!a.reply(1,requests.getOrDefault(1L,0L),r));ok(a.opened(3));f.put(3,frame);a.tick();byte[] bad=r.clone();bad[0]++;ok(!a.reply(3,requests.getOrDefault(3L,0L),bad));ok(f.aborted.contains(3L));
  ok(a.opened(4));f.put(4,frame);a.tick();time.set(15000);ok(!a.reply(4,requests.getOrDefault(4L,0L),r));ok(f.aborted.contains(4L));a.tick();ok(f.aborted.contains(2L));
  ok(a.opened(5));f.put(5,frame);a.tick();ok(a.reply(5,requests.getOrDefault(5L,0L),r));f.invalid=true;a.tick();ok(f.aborted.contains(5L));f.invalid=false;
  for(long i=6;i<14;i++)ok(a.opened(i));ok(!a.opened(14));ok(f.aborted.contains(14L));a.closeAll();ok(f.aborted.contains(13L));ok(!a.reply(13,requests.getOrDefault(13L,0L),r));
  // Two frames in one input buffer: process only the first until its reply is drained.
  time.set(16000);ok(a.opened(15));byte[] both=new byte[2*frame.length];
  System.arraycopy(frame,0,both,0,frame.length);System.arraycopy(frame,0,both,frame.length,frame.length);
  // The TCP length prefix is two bytes; change the DNS transaction ID only.
  both[frame.length+2]=9;f.put(15,both);a.tick();long first=requests.get(15L);
  ok(Arrays.equals(q,queries.get(15L)));ok(a.reply(15,first,r));
  for(int i=0;i<20;i++)a.tick();
  ok(requests.get(15L)>first);ok(queries.get(15L)[0]==9);ok(!a.reply(15,first,r));
  byte[] second=queries.get(15L);ok(a.reply(15,requests.get(15L),Dns.error(second,Dns.question(second),3)));
  a.closeAll();ok(f.aborted.contains(15L));
  System.out.println("TCP transport adapter: "+checks+" assertions OK");
 }
}
