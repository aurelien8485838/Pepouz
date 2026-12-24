package fr.pepouz.app;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Host fake engines only: counts actual periodic worker cycles, not CPU energy or Android wakes. */
public final class IdleBackoffBenchmark {
    public static void main(String[] args)throws Exception{
        AtomicInteger cycles=new AtomicInteger();AtomicReference<Throwable> failure=new AtomicReference<>();CountDownLatch ready=new CountDownLatch(2);
        MultiTcpTest.Fake a=engine(cycles),b=engine(cycles);
        TcpVpnWorker v4=new TcpVpnWorker(4,a,Runnable::run,q->q,p->{},()->true,failure::set,()->System.nanoTime()/1000000,new NetworkDiagnostics(),ready::countDown);
        TcpVpnWorker v6=new TcpVpnWorker(6,b,Runnable::run,q->q,p->{},()->true,failure::set,()->System.nanoTime()/1000000,new NetworkDiagnostics(),ready::countDown);
        try{if(!ready.await(3,TimeUnit.SECONDS))throw new AssertionError("ready");long start=System.nanoTime();int initial=cycles.get();Thread.sleep(12000);long ms=(System.nanoTime()-start)/1000000;System.out.println("idle_ms="+ms+" poll_cycles_two_workers="+(cycles.get()-initial));}
        finally{v4.close();v6.close();if(!v4.awaitStop(3000)||!v6.awaitStop(3000)||failure.get()!=null)throw new AssertionError("worker failure",failure.get());}
    }
    private static MultiTcpTest.Fake engine(AtomicInteger n){return new MultiTcpTest.Fake(){@Override public int poll(long m){n.incrementAndGet();return 0;}};}
}
