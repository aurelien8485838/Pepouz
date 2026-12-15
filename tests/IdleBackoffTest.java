package fr.bloquepub.app;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
/** Real Java workers, fake native engine. No Android or native timing claims. */
public final class IdleBackoffTest {
 public static void main(String[] args)throws Exception {
  for(int quiet=0;quiet<=100;quiet++){
   long expected=quiet<3?1000:quiet<5?5000:15000;
   if(TcpVpnWorker.pollDelay(false,quiet)!=expected||TcpVpnWorker.pollDelay(true,quiet)!=20)
       throw new AssertionError("cadence "+quiet);
  }
  for(int family:new int[]{4,6}){
   AtomicInteger polls=new AtomicInteger();AtomicReference<Throwable> error=new AtomicReference<>();
   CountDownLatch quiet=new CountDownLatch(3),offered=new CountDownLatch(1),active=new CountDownLatch(3);
   MultiTcpTest.Fake engine=new MultiTcpTest.Fake(){
    @Override public int poll(long m){polls.incrementAndGet();quiet.countDown();if(state[0]==1)active.countDown();return 0;}
    @Override public int offer(byte[] b){state[0]=1;offered.countDown();return 1;}
   };
   TcpVpnWorker w=new TcpVpnWorker(family,engine,Runnable::run,q->q,b->{},()->true,error::set,()->System.nanoTime()/1000000);
   try{
    if(!quiet.await(6,TimeUnit.SECONDS))throw new AssertionError("quiet startup");
    Thread.sleep(1300);
    if(polls.get()!=3)throw new AssertionError("idle backoff: "+polls.get());
    byte[] p=MultiTcpTest.packet(family);
    if(!w.offer(p,p.length)||!offered.await(1,TimeUnit.SECONDS))throw new AssertionError("lost wake");
    if(!active.await(1,TimeUnit.SECONDS))throw new AssertionError("active cadence");
   }finally{w.close();if(!w.awaitStop(2000)||error.get()!=null)throw new AssertionError("shutdown",error.get());}
  }
  System.out.println("Idle backoff: IPv4/IPv6 idle, packet wake, active cadence, shutdown OK");
 }
}
