package fr.pepouz.app;
public final class TcpHealthTest {
 static int n;
 static void ok(boolean b){n++;if(!b)throw new AssertionError("health "+n);}
 public static void main(String[] args)throws Exception{
  TcpHealth h=new TcpHealth();ok(h.running());ok(h.state()==TcpHealth.State.STARTING);
  h.ready(4);h.ready(4);ok(h.state()==TcpHealth.State.STARTING);h.ready(6);ok(h.state()==TcpHealth.State.READY);
  TcpHealth six=new TcpHealth();six.ready(6);six.ready(6);ok(six.state()==TcpHealth.State.STARTING);six.ready(4);ok(six.state()==TcpHealth.State.READY);
  ok(h.fail());ok(!h.running());ok(h.state()==TcpHealth.State.DEGRADED);h.ready(4);h.ready(6);ok(h.state()==TcpHealth.State.DEGRADED);ok(!h.fail());
  h.stop();ok(h.state()==TcpHealth.State.STOPPED);ok(!h.running());ok(!h.fail());h.ready(6);ok(h.state()==TcpHealth.State.STOPPED);
  TcpHealth next=new TcpHealth();ok(next.running());ok(next.fail());next.ready(6);next.ready(4);ok(next.state()==TcpHealth.State.DEGRADED);
  for(int i=0;i<100;i++){TcpHealth race=new TcpHealth();Thread a=new Thread(()->{race.ready(4);race.ready(6);});Thread b=new Thread(race::fail);a.start();b.start();a.join();b.join();ok(race.state()==TcpHealth.State.DEGRADED);}
  // Actual worker lifecycle with fake native engines: verify load and polling failures.
  for(boolean startFailure:new boolean[]{true,false}){
   TcpHealth gate=new TcpHealth();NetworkDiagnostics stats=new NetworkDiagnostics();
   java.util.concurrent.atomic.AtomicInteger failures=new java.util.concurrent.atomic.AtomicInteger(),sends=new java.util.concurrent.atomic.AtomicInteger();
   java.util.concurrent.atomic.AtomicInteger stops=new java.util.concurrent.atomic.AtomicInteger();
   MultiTcpTest.Fake engine=new MultiTcpTest.Fake(){
    @Override public int start(int f,long seed){if(startFailure)throw new UnsatisfiedLinkError("injected");return 0;}
    @Override public int poll(long millis){return -1;}
    @Override public int stop(){stops.incrementAndGet();return 0;}
   };
   TcpVpnWorker w=new TcpVpnWorker(4,engine,Runnable::run,q->q,b->sends.incrementAndGet(),gate::running,e->{failures.incrementAndGet();gate.fail();},()->System.nanoTime()/1000000,stats,()->gate.ready(4));
   try{ok(w.awaitStop(3000));ok(gate.state()==TcpHealth.State.DEGRADED);ok(failures.get()==1);ok(sends.get()==0);ok(!w.offer(MultiTcpTest.packet(4),40));ok(stops.get()==(startFailure?0:1));}finally{w.close();}
  }
  System.out.println("TCP health: "+n+" assertions OK");
 }
}
