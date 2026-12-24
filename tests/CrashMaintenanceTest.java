package fr.pepouz.app;

public final class CrashMaintenanceTest {
    private static int checks;
    private static void check(boolean b) { checks++; if (!b) throw new AssertionError("check " + checks); }
    private static final class Store implements CrashRecovery.Store {
        CrashRecovery.Window window;
        int commits;
        public CrashRecovery.Window read() { return window; }
        public void commit(CrashRecovery.Window next) { window=next; commits++; }
    }
    public static void main(String[] args) throws Exception {
        long period=6*3600000L;
        var disabled=new CrashMaintenance(null);
        check(disabled.run(RefreshPlan.FILTER,100,0)==CrashRecovery.Result.DISABLED);
        var store=new Store(); int[] reads={0}, sends={0};
        var owner=CrashRecoveryOwner.cancellable(store,()->{
            reads[0]++; return new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(150,4)};
        },(payload,cancel)->{check(!cancel.getAsBoolean()); sends[0]++;},35);
        var maintenance=new CrashMaintenance(owner);
        check(maintenance.run(RefreshPlan.MANUAL,200,0)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.APK,200,0)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.FILTER_NOW,200,0)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.FILTER,200,0)==CrashRecovery.Result.DISABLED);
        check(reads[0]==0&&store.commits==0);
        check(owner.confirm(100,false));
        check(maintenance.run(RefreshPlan.FILTER,0,0)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.FILTER,200,-1)==CrashRecovery.Result.DISABLED);
        Thread.currentThread().interrupt();
        try { check(maintenance.run(RefreshPlan.FILTER,200,0)==CrashRecovery.Result.DISABLED); }
        finally { Thread.interrupted(); }
        check(reads[0]==0);
        check(maintenance.run(RefreshPlan.FILTER,200,1)==CrashRecovery.Result.SENT);
        check(reads[0]==1&&sends[0]==1);
        check(maintenance.run(RefreshPlan.FILTER,201,1)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.FILTER,201,0)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.FILTER,201,period)==CrashRecovery.Result.DISABLED);
        check(maintenance.run(RefreshPlan.FILTER,201,period+1)==CrashRecovery.Result.EMPTY);
        check(reads[0]==2&&sends[0]==1);
        owner.requestWithdrawal();
        check(maintenance.run(RefreshPlan.FILTER,202,2*period+1)==CrashRecovery.Result.DISABLED);
        check(reads[0]==2&&sends[0]==1);
        check(owner.finishWithdrawal()==CrashRecoveryOwner.Withdrawal.CONFIRMED&&store.window==null);
        // Cancellation after reading: no transport, including an already interrupted worker.
        var second=new Store();
        var interrupted=CrashRecoveryOwner.cancellable(second,()->{
            Thread.currentThread().interrupt(); return new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(150,4)};
        },(payload,cancel)->{throw new AssertionError("interrupted transport");},35);
        check(interrupted.confirm(100,false));
        try {check(new CrashMaintenance(interrupted).run(RefreshPlan.FILTER,200,0)==CrashRecovery.Result.FAILED);}
        finally {Thread.interrupted();}
        System.out.println("Crash maintenance: "+checks+" assertions OK");
    }
}
