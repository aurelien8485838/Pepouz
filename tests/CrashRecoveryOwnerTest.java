package fr.pepouz.app;
import java.io.IOException;
import java.util.concurrent.*;
public final class CrashRecoveryOwnerTest {
    static int checks;
    static void check(boolean b) { if (!b) throw new AssertionError("check " + checks); checks++; }
    static final class Store implements CrashRecovery.Store {
        CrashRecovery.Window w; boolean fail;
        public CrashRecovery.Window read(){return w;}
        public void commit(CrashRecovery.Window next)throws IOException {if(fail)throw new IOException();w=next;}
    }
    public static void main(String[] args)throws Exception {
        Store s=new Store(); int[] reads={0}, sends={0};
        CrashRecoveryOwner x=new CrashRecoveryOwner(s,()->{reads[0]++;return new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(150,4)};},p->sends[0]++,35);
        check(x.maintain(200)==CrashRecovery.Result.DISABLED && reads[0]==0);
        check(x.confirm(100,false)); x.requestWithdrawal();
        check(x.withdrawal()==CrashRecoveryOwner.Withdrawal.PENDING);
        check(x.maintain(200)==CrashRecovery.Result.DISABLED && reads[0]==0);
        check(!x.confirm(100,false)); s.fail=true;
        check(x.finishWithdrawal()==CrashRecoveryOwner.Withdrawal.FAILED && s.w!=null);
        check(x.maintain(200)==CrashRecovery.Result.DISABLED && sends[0]==0);
        check(!x.confirm(100,false)); s.fail=false;
        check(x.finishWithdrawal()==CrashRecoveryOwner.Withdrawal.CONFIRMED && s.w==null);
        check(x.maintain(200)==CrashRecovery.Result.DISABLED);
        // Request during history read: aggregate cannot reach the transport.
        Store t=new Store(); CountDownLatch entered=new CountDownLatch(1), resume=new CountDownLatch(1);
        CrashRecoveryOwner y=new CrashRecoveryOwner(t,()->{entered.countDown();try{if(!resume.await(3,TimeUnit.SECONDS))throw new IOException();}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(e);}return new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(150,4)};},p->sends[0]++,35);
        check(y.confirm(100,false)); ExecutorService worker=Executors.newSingleThreadExecutor();
        try { Future<CrashRecovery.Result> f=worker.submit(()->y.maintain(200)); check(entered.await(3,TimeUnit.SECONDS));
            y.requestWithdrawal(); check(y.withdrawal()==CrashRecoveryOwner.Withdrawal.PENDING); resume.countDown();
            check(f.get(3,TimeUnit.SECONDS)==CrashRecovery.Result.FAILED && sends[0]==0);
            check(y.finishWithdrawal()==CrashRecoveryOwner.Withdrawal.CONFIRMED && t.w==null);
            check(y.confirm(300,false));
        } finally {resume.countDown();worker.shutdownNow();}
        // Withdrawal during confirmation: a completed disk commit must not reopen the gate.
        CountDownLatch committing = new CountDownLatch(1), release = new CountDownLatch(1);
        CrashRecovery.Store slow = new CrashRecovery.Store() {
            CrashRecovery.Window window;
            public CrashRecovery.Window read(){return window;}
            public void commit(CrashRecovery.Window next)throws IOException {
                if(next!=null){committing.countDown();try{if(!release.await(3,TimeUnit.SECONDS))throw new IOException();}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(e);}}
                window=next;
            }
        };
        CrashRecoveryOwner z=new CrashRecoveryOwner(slow,()->{throw new AssertionError("history forbidden");},p->{throw new AssertionError("send forbidden");},35);
        ExecutorService worker2=Executors.newSingleThreadExecutor();
        try {
            Future<Boolean> f=worker2.submit(()->z.confirm(100,false));
            check(committing.await(3,TimeUnit.SECONDS)); z.requestWithdrawal(); release.countDown();
            check(!f.get(3,TimeUnit.SECONDS));
            check(z.maintain(200)==CrashRecovery.Result.DISABLED);
            check(z.finishWithdrawal()==CrashRecoveryOwner.Withdrawal.CONFIRMED);
            check(slow.read()==null);
        } finally {release.countDown();worker2.shutdownNow();}
        // A transport admitted before withdrawal receives a live cancellation signal.
        CountDownLatch admitted=new CountDownLatch(1), go=new CountDownLatch(1);
        Store u=new Store();
        CrashRecoveryOwner a=CrashRecoveryOwner.cancellable(u,()->new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(150,4)},(payload,cancelled)->{
            admitted.countDown();
            try {if(!go.await(3,TimeUnit.SECONDS))throw new IOException();}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(e);}
            if(cancelled.getAsBoolean())throw new IOException("cancelled");
            sends[0]++;
        },35);
        ExecutorService worker3=Executors.newSingleThreadExecutor();
        try {
            check(a.confirm(100,false));
            Future<CrashRecovery.Result> f=worker3.submit(()->a.maintain(200));
            check(admitted.await(3,TimeUnit.SECONDS));
            a.requestWithdrawal(); check(a.withdrawal()==CrashRecoveryOwner.Withdrawal.PENDING);
            go.countDown(); check(f.get(3,TimeUnit.SECONDS)==CrashRecovery.Result.FAILED && sends[0]==0);
            check(a.finishWithdrawal()==CrashRecoveryOwner.Withdrawal.CONFIRMED && u.w==null);
        } finally {go.countDown();worker3.shutdownNow();}
        System.out.println("Crash recovery owner: "+checks+" assertions OK");
    }
}
