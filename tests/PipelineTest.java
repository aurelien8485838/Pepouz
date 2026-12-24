package fr.pepouz.app;
import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
/** Transport-only: pipelined frames, partial prefixes, ordered replies and stale IDs. */
public final class PipelineTest {
 static int checks;
 static void ok(boolean v){checks++;if(!v)throw new AssertionError("pipeline check "+checks);}
 static byte[] query(int id){return new byte[]{(byte)id,2,1,0,0,1,0,0,0,0,0,0,1,97,0,0,1,0,1};}
 static byte[] response(byte[] q){return Dns.error(q,Dns.question(q),3);}
 static byte[] join(byte[]... parts){ByteArrayOutputStream o=new ByteArrayOutputStream();for(byte[] p:parts)o.write(p,0,p.length);return o.toByteArray();}
 static class Transport implements TcpTransportAdapter.Transport{
  ArrayDeque<byte[]> in=new ArrayDeque<>();ByteArrayOutputStream out=new ByteArrayOutputStream();int reads;boolean aborted;
  public byte[] read(long c){reads++;return in.isEmpty()?new byte[0]:in.remove();}
  public int write(long c,byte[] b){int n=Math.min(5,b.length);out.write(b,0,n);return n;}
  public void abort(long c){aborted=true;}
 }
 public static void main(String[] args)throws Exception{
  AtomicLong clock=new AtomicLong();Transport f=new Transport();List<byte[]> queries=new ArrayList<>();List<Long> ids=new ArrayList<>();
  TcpTransportAdapter a=new TcpTransportAdapter(f,(c,id,q)->{ids.add(id);queries.add(q);},clock::get);
  byte[] q1=query(1),q2=query(2),q3=query(3),one=TcpDnsFraming.encode(q1),two=TcpDnsFraming.encode(q2),three=TcpDnsFraming.encode(q3);
  ok(a.opened(1));f.in.add(join(one,two,Arrays.copyOf(three,1)));f.in.add(Arrays.copyOfRange(three,1,three.length));
  a.tick();ok(queries.size()==1);ok(Arrays.equals(q1,queries.get(0)));ok(f.reads==1);ok(!a.canFinish(1));
  for(int i=0;i<5;i++)a.tick();ok(f.reads==1);ok(queries.size()==1);
  ok(a.reply(1,ids.get(0),response(q1)));for(int i=0;i<20&&queries.size()<2;i++)a.tick();
  ok(queries.size()==2);ok(Arrays.equals(q2,queries.get(1)));ok(f.reads==1);ok(ids.get(1)>ids.get(0));ok(!a.reply(1,ids.get(0),response(q1)));
  ok(a.reply(1,ids.get(1),response(q2)));for(int i=0;i<20&&queries.size()<3;i++)a.tick();
  ok(queries.size()==3);ok(Arrays.equals(q3,queries.get(2)));ok(f.reads==2);ok(!a.canFinish(1));
  ok(a.reply(1,ids.get(2),response(q3)));for(int i=0;i<20;i++)a.tick();
  ok(Arrays.equals(f.out.toByteArray(),join(TcpDnsFraming.encode(response(q1)),TcpDnsFraming.encode(response(q2)),TcpDnsFraming.encode(response(q3)))));ok(a.canFinish(1));ok(!f.aborted);
  // Invalid trailing frame must be rejected only after previous valid reply drained.
  a.closed(1);ok(a.opened(2));f.in.add(join(one,new byte[]{0,1,0}));a.tick();ok(queries.size()==4);ok(!f.aborted);ok(a.reply(2,ids.get(3),response(q1)));for(int i=0;i<20;i++)a.tick();ok(f.aborted);ok(!a.canFinish(2));
  System.out.println("TCP bounded pipeline: "+checks+" assertions OK");
 }
}
