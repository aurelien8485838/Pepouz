package fr.pepouz.app;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
public final class NetworkTest {
 static int checks;
 static void ok(boolean b){if(!b)throw new AssertionError("Network test "+(checks+1));checks++;}
 static byte[] query(){return new byte[]{1,2,1,0,0,1,0,0,0,0,0,0,1,'a',3,'c','o','m',0,0,1,0,1};}
 // Insert the synthetic answer before any additional records (including OPT).
 static byte[] answer(byte[] q,long ttl){int p=Dns.question(q).end;byte[] r=Arrays.copyOf(q,q.length+16);System.arraycopy(q,p,r,p+16,q.length-p);r[2]=(byte)0x81;r[3]=(byte)0x80;Dns.put(r,6,1);r[p]=(byte)0xc0;r[p+1]=12;Dns.put(r,p+2,1);Dns.put(r,p+4,1);DnsCache.put32(r,p+6,ttl);Dns.put(r,p+10,4);r[p+12]=1;r[p+13]=2;r[p+14]=3;r[p+15]=4;return r;}
 public static void main(String[] args)throws Exception{
 byte[] q=query(),r=answer(q,10);AtomicLong now=new AtomicLong();DnsCache cache=new DnsCache(2,8192,now::get);cache.put(q,r);ok(cache.size()==1);ok(Arrays.equals(cache.get(q),r));byte[] q2=q.clone();q2[0]=42;now.set(3000);byte[] hit=cache.get(q2);ok(hit[0]==42);ok(DnsCache.u32(hit,q.length+6)==7);ok(DnsCache.u32(r,q.length+6)==10);hit[0]=0;ok(cache.get(q2)[0]==42);now.set(10000);ok(cache.get(q)==null);ok(cache.size()==0);
 cache.put(q,answer(q,0));ok(cache.size()==0);cache.put(q,Dns.error(q,Dns.question(q),3));ok(cache.size()==0);byte[] tc=r.clone();tc[2]|=2;cache.put(q,tc);ok(cache.size()==0);cache.put(q,Arrays.copyOf(r,r.length-1));ok(cache.size()==0);byte[] bad=r.clone();bad[q.length+1]=(byte)255;cache.put(q,bad);ok(cache.size()==0);cache.put(q,Arrays.copyOf(r,r.length+1));ok(cache.size()==0);
 byte[] edns=Arrays.copyOf(q,q.length+11);Dns.put(edns,10,1);Dns.put(edns,q.length+1,41);Dns.put(edns,q.length+3,1232);ok(Dns.udpSize(q)==512);ok(Dns.udpSize(edns)==1232);cache.put(edns,answer(edns,20));ok(cache.size()==0);edns[edns.length-1]=1;ok(Dns.udpSize(edns)==512);edns[edns.length-1]=0;
 byte[] large=Arrays.copyOf(r,1000);ok(Dns.fitUdp(q,Dns.question(q),large,1472).length==q.length);ok((Dns.fitUdp(q,Dns.question(q),large,1472)[2]&2)!=0);ok(Dns.fitUdp(edns,Dns.question(edns),large,1452)==large);ok(Dns.fitUdp(edns,Dns.question(edns),large,800).length==q.length);
 byte[] b=q.clone(),c=q.clone();b[13]='b';c[13]='c';cache.put(q,r);cache.put(b,answer(b,10));cache.get(q);cache.put(c,answer(c,10));ok(cache.get(b)==null);ok(cache.get(q)!=null);ok(cache.size()==2);cache.clear();ok(cache.size()==0);DnsCache tiny=new DnsCache(2,32,now::get);tiny.put(q,r);ok(tiny.size()==0);
 AtomicInteger requests=new AtomicInteger();Resolver resolver=new Resolver(x->{requests.incrementAndGet();return answer(x,30);},now::get);resolver.resolve(q);resolver.resolve(q2);ok(requests.get()==1);resolver.networkChanged();resolver.resolve(q);ok(requests.get()==2);
 CountDownLatch started=new CountDownLatch(1),release=new CountDownLatch(1);AtomicInteger raced=new AtomicInteger();Resolver racing=new Resolver(x->{raced.incrementAndGet();started.countDown();try{release.await();}catch(InterruptedException e){throw new java.io.InterruptedIOException();}return answer(x,30);},now::get);ExecutorService pool=Executors.newSingleThreadExecutor();try{Future<Boolean> f=pool.submit(()->Dns.validResponse(q,racing.resolve(q)));ok(started.await(2,TimeUnit.SECONDS));racing.networkChanged();release.countDown();ok(f.get(2,TimeUnit.SECONDS));ok(raced.get()==1);racing.resolve(q);ok(raced.get()==2);}finally{release.countDown();pool.shutdownNow();}
 // Leaving Wi-Fi: a question that fails because the network changed under it is asked once more, and only once.
 AtomicInteger asked=new AtomicInteger();AtomicReference<Resolver> self=new AtomicReference<>();
 self.set(new Resolver(x->{if(asked.incrementAndGet()==1){self.get().networkChanged();throw new java.io.IOException("Wi-Fi perdu");}return answer(x,30);},now::get));
 ok(Dns.validResponse(q,self.get().resolve(q)));ok(asked.get()==2);ok(self.get().isHealthy());
 AtomicInteger always=new AtomicInteger();AtomicReference<Resolver> flapping=new AtomicReference<>();
 flapping.set(new Resolver(x->{always.incrementAndGet();flapping.get().networkChanged();throw new java.io.IOException("instable");},now::get));
 try{flapping.get().resolve(q);ok(false);}catch(java.io.IOException e){ok(always.get()==2);}
 // Too late, or on the same network: no second question.
 AtomicInteger late=new AtomicInteger();AtomicReference<Resolver> slow=new AtomicReference<>();
 slow.set(new Resolver(x->{late.incrementAndGet();now.addAndGet(4001);slow.get().networkChanged();throw new java.io.IOException("lent");},now::get));
 try{slow.get().resolve(q);ok(false);}catch(java.io.IOException e){ok(late.get()==1);}
 // One second of rest at first; it grows for services that do not answer, not for a phone without any network.
 for(boolean nowhere:new boolean[]{true,false}){AtomicInteger tries=new AtomicInteger();Resolver rest=new Resolver(x->{tries.incrementAndGet();throw nowhere?new java.net.UnknownHostException("dns"):new java.net.SocketTimeoutException("dns");},now::get);
  for(int i=0;i<5;i++)try{rest.resolve(q);ok(false);}catch(java.io.IOException e){}ok(tries.get()==3);
  now.addAndGet(999);try{rest.resolve(q);}catch(java.io.IOException e){}ok(tries.get()==3);
  now.addAndGet(1);try{rest.resolve(q);}catch(java.io.IOException e){}ok(tries.get()==4);
  now.addAndGet(1000);try{rest.resolve(q);}catch(java.io.IOException e){}ok(tries.get()==(nowhere?5:4));
  now.addAndGet(28000);try{rest.resolve(q);}catch(java.io.IOException e){}ok(rest.prolongedOutage());}
 AtomicInteger same=new AtomicInteger();Resolver still=new Resolver(x->{same.incrementAndGet();throw new java.io.IOException("panne");},now::get);
 try{still.resolve(q);ok(false);}catch(java.io.IOException e){ok(same.get()==1);}
 // Two upstream requests can overlap on a cache miss. The last completed
 // NXDOMAIN must not leave the earlier positive response in the cache.
 DnsCache superseded=new DnsCache(2,8192,now::get);
 superseded.put(q,r);superseded.put(q,Dns.error(q,Dns.question(q),2));ok(superseded.get(q)!=null);
 superseded.put(q,tc);ok(superseded.get(q)!=null);
 superseded.put(q,Arrays.copyOf(r,r.length-1));ok(superseded.get(q)!=null);
 superseded.put(q,Dns.error(q,Dns.question(q),3));ok(superseded.get(q)==null);
 superseded.put(q,r);superseded.put(q,answer(q,0));ok(superseded.get(q)==null);
 superseded.put(q,r);superseded.put(q,Dns.error(q,Dns.question(q),0));ok(superseded.get(q)==null);
 CountDownLatch firstEntered=new CountDownLatch(1),secondEntered=new CountDownLatch(1),firstRelease=new CountDownLatch(1),secondRelease=new CountDownLatch(1);
 AtomicInteger overlapCalls=new AtomicInteger();Resolver overlap=new Resolver(x->{int call=overlapCalls.incrementAndGet();try{if(call==1){firstEntered.countDown();firstRelease.await();return answer(x,30);}if(call==2){secondEntered.countDown();secondRelease.await();}}catch(InterruptedException e){Thread.currentThread().interrupt();throw new java.io.InterruptedIOException();}return Dns.error(x,Dns.question(x),3);},now::get);
 ExecutorService concurrent=Executors.newFixedThreadPool(2);try{Future<byte[]> first=concurrent.submit(()->overlap.resolve(q));ok(firstEntered.await(2,TimeUnit.SECONDS));Future<byte[]> second=concurrent.submit(()->overlap.resolve(q2));ok(secondEntered.await(2,TimeUnit.SECONDS));firstRelease.countDown();ok((first.get(2,TimeUnit.SECONDS)[3]&15)==0);secondRelease.countDown();ok((second.get(2,TimeUnit.SECONDS)[3]&15)==3);ok((overlap.resolve(q)[3]&15)==3);ok(overlapCalls.get()==3);}finally{firstRelease.countDown();secondRelease.countDown();concurrent.shutdownNow();}
 Random random=new Random(13);for(int i=0;i<100000;i++){byte[] f=Arrays.copyOf(r,q.length+random.nextInt(100));for(int j=q.length;j<f.length;j++)f[j]=(byte)random.nextInt(256);cache.put(q,f);Dns.udpSize(f);}ok(true);
 System.out.println(checks+" assertions réseau OK; 100000 réponses mutées sans exception");}
}
