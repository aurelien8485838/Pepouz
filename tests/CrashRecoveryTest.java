package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class CrashRecoveryTest {
    static int checks;
    static void check(boolean b) { if (!b) throw new AssertionError("check " + (++checks)); checks++; }
    static final class Disk implements CrashRecovery.Store {
        CrashRecovery.Window w; boolean fail;
        public CrashRecovery.Window read() { return w; }
        public void commit(CrashRecovery.Window next) throws IOException { if (fail) throw new IOException(); w=next; }
    }
    static final class IO implements CrashRecovery.History, CrashReports.Transport {
        int reads, sends; boolean fail; String payload;
        CrashExitWindow.Exit[] exits = {new CrashExitWindow.Exit(150,4),new CrashExitWindow.Exit(140,5)};
        public CrashExitWindow.Exit[] read() { reads++; return exits; }
        public void send(byte[] b) throws IOException { sends++; payload=new String(b,StandardCharsets.US_ASCII); if(fail) throw new IOException(); }
    }
    public static void main(String[] args) {
        Disk d=new Disk(); IO io=new IO();
        CrashRecovery a=new CrashRecovery(d,io,io,35);
        check(a.recover(200)==CrashRecovery.Result.DISABLED); check(io.reads==0);
        check(a.confirm(100,false)); check(d.w.consumedThrough==100);
        CrashRecovery b=new CrashRecovery(d,io,io,35);
        check(b.recover(200)==CrashRecovery.Result.DISABLED); check(io.reads==0);
        check(b.confirm(200,true)); check(b.recover(200)==CrashRecovery.Result.SENT);
        check(io.payload.equals("{\"schema\":1,\"versionCode\":35,\"java\":1,\"native\":1}"));
        check(d.w.consumedThrough==200); check(b.recover(201)==CrashRecovery.Result.EMPTY); check(io.sends==1);
        d.fail=true; check(!b.revoke()); check(b.recover(202)==CrashRecovery.Result.DISABLED);
        d.fail=false; CrashRecovery c=new CrashRecovery(d,io,io,35);
        check(c.recover(203)==CrashRecovery.Result.DISABLED); check(c.confirm(203,false)); check(d.w.consentAt==203);
        check(c.recover(204)==CrashRecovery.Result.EMPTY);
        check(c.revoke()); check(d.w==null);
        check(c.confirm(100,false)); io.fail=true; check(c.recover(200)==CrashRecovery.Result.FAILED);
        check(d.w.consumedThrough==200); check(c.recover(201)==CrashRecovery.Result.EMPTY); check(io.sends==2);
        check(c.recover(199)==CrashRecovery.Result.DISABLED); check(d.w==null);
        check(c.confirm(100,false)); d.fail=true; check(c.recover(200)==CrashRecovery.Result.FAILED); check(io.sends==2);
        d.fail=false; check(c.recover(201)==CrashRecovery.Result.DISABLED);
        CrashRecovery v=new CrashRecovery(d,io,io,36); check(v.confirm(200,true)); check(d.w.version==36 && d.w.consentAt==200);
        check(v.recover(201)==CrashRecovery.Result.EMPTY);
        CrashRecovery no=new CrashRecovery(d,io,null,36); check(!no.confirm(202,true)); check(no.recover(202)==CrashRecovery.Result.DISABLED);
        io.exits=null; check(v.recover(202)==CrashRecovery.Result.AMBIGUOUS); check(d.w.consumedThrough==201);
        System.out.println("Crash recovery: "+checks+" assertions OK");
    }
}
