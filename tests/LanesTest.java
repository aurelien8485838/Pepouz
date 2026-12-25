package fr.pepouz.app;
import java.io.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Fewer questions together once a slow network has timed out, all of them again when it answers. */
public final class LanesTest {
    private static int checks;
    private static void ok(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
    public static void main(String[] args)throws Exception{
        AtomicLong now=new AtomicLong(5_000_000_000L);
        Net.Lanes lanes=new Net.Lanes(now::get);
        ok(lanes.limit()==8);
        // Eight questions lost in the same second are one event, not three.
        for(int i=0;i<8;i++)lanes.timedOut();
        ok(lanes.limit()==4);
        now.addAndGet(999_999_999L);lanes.timedOut();ok(lanes.limit()==4);
        now.addAndGet(1);lanes.timedOut();ok(lanes.limit()==2);
        now.addAndGet(9_000_000_000L);lanes.timedOut();ok(lanes.limit()==2);
        // One more lane for each full round of answers, never above eight.
        lanes.answered();ok(lanes.limit()==2);lanes.answered();ok(lanes.limit()==3);
        for(int i=0;i<3+4+5+6;i++)lanes.answered();ok(lanes.limit()==7);
        for(int i=0;i<100;i++)lanes.answered();ok(lanes.limit()==8);
        // A timeout starts the round again.
        now.addAndGet(9_000_000_000L);lanes.timedOut();for(int i=0;i<3;i++)lanes.answered();
        now.addAndGet(1);lanes.timedOut();ok(lanes.limit()==4);for(int i=0;i<3;i++)lanes.answered();ok(lanes.limit()==4);lanes.answered();ok(lanes.limit()==5);
        // Another network owes nothing to the slow one.
        lanes.reset();ok(lanes.limit()==8);
        // The ninth waits for a place and gets it.
        Net.Lanes real=new Net.Lanes(System::nanoTime);
        for(int i=0;i<8;i++)real.enter();
        ExecutorService pool=Executors.newSingleThreadExecutor();
        try{
            Future<Boolean> ninth=pool.submit(()->{real.enter();return true;});
            try{ninth.get(200,TimeUnit.MILLISECONDS);ok(false);}catch(TimeoutException e){ok(true);}
            real.leave();ok(ninth.get(2,TimeUnit.SECONDS));
            // Stopping the protection frees a waiting question at once.
            CountDownLatch waiting=new CountDownLatch(1);AtomicBoolean flag=new AtomicBoolean();
            Future<Boolean> stopped=pool.submit(()->{waiting.countDown();try{real.enter();return false;}catch(InterruptedIOException e){flag.set(Thread.interrupted());return true;}});
            waiting.await();Thread.sleep(100);pool.shutdownNow();ok(stopped.get(2,TimeUnit.SECONDS));ok(flag.get());
        }finally{pool.shutdownNow();}
        // No place within four seconds: a cancellation, never counted as an outage of the services.
        AtomicLong jump=new AtomicLong();Net.Lanes full=new Net.Lanes(()->jump.getAndAdd(4_000_000_000L));
        for(int i=0;i<8;i++)full.enter();
        try{full.enter();ok(false);}catch(InterruptedIOException e){ok(!(e instanceof java.net.SocketTimeoutException));}
        System.out.println("LanesTest "+checks+" checks");
    }
}
