package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;

public final class CrashReportsTest {
    private static int checks;
    private static void check(boolean ok) { checks++; if (!ok) throw new AssertionError("check " + checks); }
    static final class Store implements CrashReports.Store {
        CrashReports.State state;
        boolean failRead, failWrite;
        int writes;
        public CrashReports.State read() throws IOException { if (failRead) throw new IOException(); return state; }
        public void commit(CrashReports.State s) throws IOException { if (failWrite) throw new IOException(); state=s; writes++; }
    }
    static final class Wire implements CrashReports.Transport {
        int calls; String body; boolean fail;
        public void send(byte[] b) throws IOException { calls++; body=new String(b, StandardCharsets.US_ASCII); if (fail) throw new IOException(); }
    }
    public static void main(String[] args) throws Exception {
        Store s=new Store(); Wire w=new Wire(); long t=1000;
        CrashReports disabled=new CrashReports(s,null,35);
        check(!disabled.consent(true)); check(!disabled.record(CrashReports.Kind.UNCAUGHT_JAVA,t));
        check(disabled.flush(t)==CrashReports.Result.DISABLED); check(s.writes==0);
        CrashReports c=new CrashReports(s,w,35);
        check(!c.record(CrashReports.Kind.UNCAUGHT_JAVA,t)); check(c.flush(t)==CrashReports.Result.DISABLED); check(w.calls==0);
        check(c.consent(true)); check(c.flush(t)==CrashReports.Result.EMPTY);
        check(!c.record(null,t)); check(!c.record(CrashReports.Kind.NATIVE_FAILURE,0));
        for(int i=0;i<300;i++) check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,t));
        check(c.record(CrashReports.Kind.NATIVE_FAILURE,t+1)); check(s.state.javaCount==255); check(s.state.firstSeen==t);
        check(c.consent(true)); check(s.state.javaCount==255);
        int before=s.writes; check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,t)); check(s.writes==before);
        check(c.flush(t+2)==CrashReports.Result.SENT); check(w.calls==1);
        check(w.body.equals("{\"schema\":1,\"versionCode\":35,\"java\":255,\"native\":1}"));
        check(c.flush(t+3)==CrashReports.Result.EMPTY); check(w.calls==1);
        check(c.record(CrashReports.Kind.NATIVE_FAILURE,t));
        check(c.flush(t+CrashReports.LOCAL_TTL_MS)==CrashReports.Result.DISCARDED); check(w.calls==1);
        check(c.record(CrashReports.Kind.NATIVE_FAILURE,t)); check(c.flush(t-1)==CrashReports.Result.DISCARDED);
        check(c.record(CrashReports.Kind.NATIVE_FAILURE,t)); check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,t-1));
        check(s.state.nativeCount==0); check(s.state.javaCount==1);
        check(c.consent(false)); check(!s.state.consent&&s.state.empty()); check(c.flush(t)==CrashReports.Result.DISABLED);
        c=new CrashReports(s,w,35); check(!c.record(CrashReports.Kind.NATIVE_FAILURE,t));
        check(c.consent(true)); check(c.record(CrashReports.Kind.NATIVE_FAILURE,t));
        w.fail=true; check(c.flush(t)==CrashReports.Result.FAILED); check(c.flush(t)==CrashReports.Result.EMPTY); check(w.calls==2);
        check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,t)); s.failWrite=true;
        check(c.flush(t)==CrashReports.Result.FAILED); check(w.calls==2); check(!c.consent(false));
        check(!c.record(CrashReports.Kind.UNCAUGHT_JAVA,t)); check(c.flush(t)==CrashReports.Result.DISABLED);
        s.failWrite=false; check(c.consent(false)); check(!c.consent(true)); // fault stays latched
        s.state=new CrashReports.State(false,t,35,1,0); c=new CrashReports(s,w,35);
        check(c.flush(t)==CrashReports.Result.DISABLED); check(!c.record(CrashReports.Kind.UNCAUGHT_JAVA,t));
        s.state=CrashReports.State.on(); s.failRead=true; c=new CrashReports(s,w,35);
        check(!c.record(CrashReports.Kind.UNCAUGHT_JAVA,t)); check(c.flush(t)==CrashReports.Result.DISABLED);
        check(w.calls==2);
        s.failRead=false; s.state=CrashReports.State.on(); w.fail=false;
        c=new CrashReports(s,w,35); check(c.consent(true)); check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,t));
        c=new CrashReports(s,w,36); check(c.flush(t)==CrashReports.Result.DISABLED); check(w.calls==2);
        check(c.consent(true)); check(s.state.empty());
        check(c.record(CrashReports.Kind.NATIVE_FAILURE,t)); check(s.state.version==36);
        check(c.flush(t)==CrashReports.Result.SENT); check(w.calls==3); check(w.body.contains("\"versionCode\":36"));
        Store purgeStore=new Store(); Wire purgeWire=new Wire();
        CrashReports purge=new CrashReports(purgeStore,purgeWire,35);
        check(purge.purge(t));check(purgeStore.writes==0);
        check(purge.consent(true));check(purge.record(CrashReports.Kind.NATIVE_FAILURE,t));
        check(purge.purge(t+1));check(purgeStore.state.nativeCount==1);
        CrashReports offline=new CrashReports(purgeStore,null,35);
        check(offline.purge(t+CrashReports.LOCAL_TTL_MS));check(purgeStore.state.empty());check(purgeStore.state.consent);check(purgeWire.calls==0);
        check(purge.record(CrashReports.Kind.NATIVE_FAILURE,t));purgeStore.failWrite=true;
        check(!offline.purge(t-1));check(!offline.purge(t));check(purgeWire.calls==0);
        failedRevocation();
        concurrent();
        System.out.println("Crash reports: "+checks+" assertions OK");
    }
    private static void failedRevocation() {
        Store s=new Store(); Wire w=new Wire(); long t=1000;
        CrashReports c=new CrashReports(s,w,35);
        check(c.consent(true)); check(c.record(CrashReports.Kind.NATIVE_FAILURE,t));
        s.failWrite=true; check(!c.consent(false)); check(s.state.consent);
        check(c.flush(t)==CrashReports.Result.DISABLED);
        c=new CrashReports(s,w,35);
        check(!c.record(CrashReports.Kind.NATIVE_FAILURE,t));
        check(c.flush(t)==CrashReports.Result.DISABLED); check(!c.consent(true));
        s.failWrite=false; c=new CrashReports(s,w,35);
        check(c.flush(t)==CrashReports.Result.DISABLED); check(w.calls==0);
        check(c.consent(true)); check(s.state.empty());
        check(c.flush(t)==CrashReports.Result.EMPTY); check(w.calls==0);
        check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,t));
        check(c.flush(t)==CrashReports.Result.SENT); check(w.calls==1);
        check(w.body.contains("\"native\":0"));
    }
    private static void concurrent() throws Exception {
        Store s=new Store(); CountDownLatch entered=new CountDownLatch(1), release=new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger calls=new java.util.concurrent.atomic.AtomicInteger();
        CrashReports c=new CrashReports(s,b->{
            calls.incrementAndGet(); entered.countDown();
            try { if(!release.await(5,TimeUnit.SECONDS)) throw new IOException(); }
            catch(InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException(); }
        },35);
        ExecutorService pool=Executors.newFixedThreadPool(3);
        try {
            check(c.consent(true)); check(c.record(CrashReports.Kind.UNCAUGHT_JAVA,100));
            Future<CrashReports.Result> first=pool.submit(()->c.flush(101));
            check(entered.await(5,TimeUnit.SECONDS));
            Future<CrashReports.Result> second=pool.submit(()->c.flush(102));
            Future<Boolean> revoke=pool.submit(()->c.consent(false));
            release.countDown();
            check(first.get(5,TimeUnit.SECONDS)==CrashReports.Result.SENT);
            CrashReports.Result next=second.get(5,TimeUnit.SECONDS);
            check(next==CrashReports.Result.EMPTY||next==CrashReports.Result.DISABLED);
            check(revoke.get(5,TimeUnit.SECONDS)); check(calls.get()==1);
            check(c.flush(103)==CrashReports.Result.DISABLED);
            check(!c.record(CrashReports.Kind.NATIVE_FAILURE,104)); check(!s.state.consent);
        } finally { release.countDown(); pool.shutdownNow(); }

    }
}
