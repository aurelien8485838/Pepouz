package fr.bloquepub.app;

import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public final class ResourceLifecycleTest {
    private static int checks;
    private static void ok(boolean b){checks++;if(!b)throw new AssertionError("resource lifecycle "+checks);}
    public static void main(String[] args)throws Exception{
        ok(UiRefresh.interval(false,false)==5000);ok(UiRefresh.interval(true,false)==2000);
        ok(UiRefresh.interval(true,true)==1000);ok(UiRefresh.interval(false,true)==1000);
        ProbeGate g=new ProbeGate();ok(g.phase()==ProbeGate.Phase.IDLE);ok(!g.stop());
        long invalid=g.arm();ok(g.phase()==ProbeGate.Phase.CANCELLED);ok(!g.baseline(invalid));
        g.start();long t=g.arm();ok(g.baseline(t));g.start();ok(!g.stop());ok(g.phase()==ProbeGate.Phase.ARMED);
        ok(g.stop());ok(g.phase()==ProbeGate.Phase.WAITING);ok(g.sample(t));ok(g.finish(t));ok(g.phase()==ProbeGate.Phase.DONE);
        g.start();ok(g.phase()==ProbeGate.Phase.DONE);long t2=g.arm();ok(g.baseline(t2));ok(g.stop());g.start();ok(g.phase()==ProbeGate.Phase.CANCELLED);ok(!g.sample(t2));
        long t3=g.arm();ok(g.baseline(t3));ok(g.stop());ok(g.sample(t3));g.start();ok(!g.finish(t3));
        long t4=g.arm();ok(!g.stop());ok(!g.baseline(t4));g.start();long t5=g.arm();long t6=g.arm();ok(!g.baseline(t5));ok(g.baseline(t6));
        ok(g.stop());ok(g.sample(t6));ok(g.finish(t6));
        // Notification before and during the condition check must not lose queued work.
        WorkerWake wake=new WorkerWake();AtomicBoolean pending=new AtomicBoolean(true);wake.signal();wake.await(pending::get,10000);ok(pending.get());
        for(int i=0;i<100;i++){
            WorkerWake w=new WorkerWake();AtomicBoolean queued=new AtomicBoolean();CountDownLatch entered=new CountDownLatch(1),done=new CountDownLatch(1);AtomicReference<Throwable> error=new AtomicReference<>();
            Thread waiter=new Thread(()->{try{w.await(()->{entered.countDown();return queued.get();},10000);}catch(Throwable e){error.set(e);}finally{done.countDown();}});waiter.start();
            try{ok(entered.await(2,TimeUnit.SECONDS));queued.set(true);w.signal();ok(done.await(2,TimeUnit.SECONDS));ok(error.get()==null);}finally{waiter.interrupt();waiter.join(2000);}
        }
        NetworkDiagnostics d=new NetworkDiagnostics();d.complete(0,true,false,1);d.complete(3,true,false,2);d.complete(2,false,false,3);ok(d.blocked()==2);ok(d.blocked()==d.snapshot().blocked());
        d.tcpPoll(4);d.tcpPoll(6);d.tcpPoll(4);ok(d.snapshot().tcpPolls[0]==2);ok(d.snapshot().tcpPolls[1]==1);long[] a=d.snapshot().tcpPolls;a[0]=100;ok(d.snapshot().tcpPolls[0]==2);
        // Verify a real worker immediately observes packets, even with a long idle timeout.
        CountDownLatch ready=new CountDownLatch(1),offered=new CountDownLatch(1);AtomicReference<Throwable> error=new AtomicReference<>();
        MultiTcpTest.Fake engine=new MultiTcpTest.Fake(){@Override public int offer(byte[] b){offered.countDown();return 1;}};
        TcpVpnWorker w=new TcpVpnWorker(4,engine,Runnable::run,q->q,b->{},()->true,error::set,()->System.nanoTime()/1000000,d,ready::countDown);
        try{ok(ready.await(3,TimeUnit.SECONDS));byte[] packet=MultiTcpTest.packet(4);ok(w.offer(packet,packet.length));ok(offered.await(2,TimeUnit.SECONDS));}finally{w.close();}
        ok(w.awaitStop(3000));ok(error.get()==null);
        // A producer already inside the running predicate when close occurs must not
        // accept a packet after the worker has terminated and cleared its queues.
        CountDownLatch checking=new CountDownLatch(1),release=new CountDownLatch(1);
        AtomicBoolean accepted=new AtomicBoolean(true);AtomicReference<Throwable> lateError=new AtomicReference<>();
        TcpVpnWorker late=new TcpVpnWorker(4,new MultiTcpTest.Fake(),Runnable::run,q->q,b->{},()->{
            if(Thread.currentThread().getName().equals("late-offer-test")){
                checking.countDown();try{if(!release.await(5,TimeUnit.SECONDS))throw new AssertionError("producer timeout");}
                catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}
            }return true;
        },lateError::set,()->System.nanoTime()/1000000);
        Thread producer=new Thread(()->{try{byte[] packet=MultiTcpTest.packet(4);accepted.set(late.offer(packet,packet.length));}catch(Throwable e){lateError.set(e);}},"late-offer-test");
        producer.start();
        try{ok(checking.await(3,TimeUnit.SECONDS));late.close();ok(late.awaitStop(3000));}
        finally{late.close();release.countDown();producer.join(3000);}
        ok(!producer.isAlive());ok(lateError.get()==null);ok(!accepted.get());
        // A DNS task can finish after shutdown, even if its second alive() check began earlier.
        CountDownLatch taskReady=new CountDownLatch(1),replyChecking=new CountDownLatch(1),replyRelease=new CountDownLatch(1);
        AtomicReference<Runnable> taskRef=new AtomicReference<>();AtomicInteger replyChecks=new AtomicInteger();AtomicReference<Throwable> replyError=new AtomicReference<>();
        MultiTcpTest.Fake replyEngine=new MultiTcpTest.Fake();replyEngine.state[0]=1;replyEngine.inputs.put(0,TcpDnsFraming.encode(MultiTcpTest.query(1)));
        TcpVpnWorker replyWorker=new TcpVpnWorker(4,replyEngine,task->{taskRef.set(task);taskReady.countDown();},q->Dns.error(q,Dns.question(q),3),b->{},()->{
            if(Thread.currentThread().getName().equals("late-reply-test")&&replyChecks.incrementAndGet()==2){
                replyChecking.countDown();try{if(!replyRelease.await(5,TimeUnit.SECONDS))throw new AssertionError("reply timeout");}
                catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}
            }return true;
        },replyError::set,()->0L);
        Thread replyProducer=new Thread(()->{try{taskRef.get().run();}catch(Throwable e){replyError.set(e);}},"late-reply-test");
        try{ok(taskReady.await(3,TimeUnit.SECONDS));replyProducer.start();ok(replyChecking.await(3,TimeUnit.SECONDS));replyWorker.close();ok(replyWorker.awaitStop(3000));}
        finally{replyWorker.close();replyRelease.countDown();replyProducer.join(3000);}
        ok(!replyProducer.isAlive());ok(replyError.get()==null);
        java.lang.reflect.Field replyQueue=TcpVpnWorker.class.getDeclaredField("replies");replyQueue.setAccessible(true);
        ok(((java.util.Queue<?>)replyQueue.get(replyWorker)).isEmpty());
        // Keep the worker occupied to demonstrate the ordinary FutureTask cancellation
        // retention and verify that the production refresh queue unlinks immediately.
        RefreshQueue refresh=new RefreshQueue();
        CountDownLatch occupied=new CountDownLatch(1),unblock=new CountDownLatch(1);
        AtomicInteger executed=new AtomicInteger();
        try{
            refresh.execute(()->{occupied.countDown();try{unblock.await();}catch(InterruptedException e){Thread.currentThread().interrupt();}});
            ok(occupied.await(3,TimeUnit.SECONDS));
            FutureTask<Void> historical=new FutureTask<>(()->{executed.incrementAndGet();return null;});
            refresh.execute(historical);historical.cancel(true);
            ok(refresh.getQueue().contains(historical)); // Previous cancellation semantics.
            refresh.remove(historical);
            FutureTask<Void> legitimate=new FutureTask<>(()->{executed.incrementAndGet();return null;});
            refresh.execute(legitimate);
            for(int i=0;i<1000;i++){
                FutureTask<Void> cancelled=new FutureTask<>(()->{executed.incrementAndGet();return null;});
                refresh.execute(cancelled);refresh.cancel(cancelled);
                ok(cancelled.isCancelled()&&refresh.getQueue().size()==1&&refresh.getQueue().contains(legitimate));
            }
            refresh.cancel(null);ok(!legitimate.isCancelled());
            unblock.countDown();legitimate.get(3,TimeUnit.SECONDS);ok(executed.get()==1);
        }finally{unblock.countDown();refresh.shutdownNow();ok(refresh.awaitTermination(3,TimeUnit.SECONDS));}
        // The maintenance executor releases idle threads without losing later work.
        RefreshQueue idleRefresh=new RefreshQueue(25);
        try{
            ok(idleRefresh.allowsCoreThreadTimeOut());
            ok(idleRefresh.submit(()->42).get(3,TimeUnit.SECONDS)==42);
            long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
            while(idleRefresh.getPoolSize()!=0&&System.nanoTime()<deadline)Thread.sleep(10);
            ok(idleRefresh.getPoolSize()==0);
            ok(idleRefresh.submit(()->43).get(3,TimeUnit.SECONDS)==43);
        }finally{idleRefresh.shutdownNow();ok(idleRefresh.awaitTermination(3,TimeUnit.SECONDS));}
        System.out.println("Resource lifecycle and wake gate: "+checks+" assertions OK");
    }
}
