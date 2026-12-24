package fr.pepouz.app;
import java.io.*;
import java.nio.file.*;
public final class CrashRecoveryLockedStoreTest {
    static int checks;
    static void check(boolean b){if(!b)throw new AssertionError("check "+checks); checks++;}
    public static void main(String[] args) throws Exception {
        if(args.length>0){
            CrashRecoveryLockedStore s=new CrashRecoveryLockedStore(Paths.get(args[0]));
            try { s.transaction(()->true); System.exit(2); } catch(IOException expected){return;}
        }
        Path dir=Files.createTempDirectory("recovery-lock-"), file=dir.resolve("state");
        try {
            CrashRecoveryLockedStore a=new CrashRecoveryLockedStore(file), b=new CrashRecoveryLockedStore(file);
            int[] reads={0}, sends={0};
            CrashRecovery.History h=()->{reads[0]++;return new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(150,4)};};
            CrashReports.Transport t=bytes->{sends[0]++;};
            CrashRecovery x=new CrashRecovery(a,h,t,35), y=new CrashRecovery(b,h,t,35);
            check(x.recover(200)==CrashRecovery.Result.DISABLED && reads[0]==0);
            check(x.confirm(100,false)); check(y.confirm(100,false));
            check(x.recover(200)==CrashRecovery.Result.DISABLED && reads[0]==0);
            check(y.recover(200)==CrashRecovery.Result.SENT && sends[0]==1);
            check(y.recover(201)==CrashRecovery.Result.EMPTY && sends[0]==1);
            check(x.revoke()); check(y.recover(202)==CrashRecovery.Result.DISABLED);
            check(x.confirm(100,false)); check(y.revoke()); check(y.confirm(100,false));
            check(x.recover(200)==CrashRecovery.Result.DISABLED);
            check(y.revoke());
            try { a.read(); throw new AssertionError("unlocked read"); } catch(IOException expected){checks++;}
            try { a.commit(null); throw new AssertionError("unlocked write"); } catch(IOException expected){checks++;}
            a.transaction(()->{
                try { b.transaction(()->true); throw new AssertionError("overlap"); } catch(IOException expected){checks++;}
                Process p=new ProcessBuilder(Paths.get(System.getProperty("java.home"),"bin","java").toString(),"-cp",System.getProperty("java.class.path"),CrashRecoveryLockedStoreTest.class.getName(),file.toString()).start();
                try { check(p.waitFor()==0); } catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(e);}
                return null;
            });
            check(a.transaction(()->a.read())==null);
            check(x.confirm(100,false)); byte[] raw=Files.readAllBytes(file); raw[10]^=1; Files.write(file,raw);
            int before=reads[0]; check(x.recover(200)==CrashRecovery.Result.FAILED && reads[0]==before);
            check(x.recover(201)==CrashRecovery.Result.DISABLED);
        } finally {try(DirectoryStream<Path> paths=Files.newDirectoryStream(dir)){for(Path p:paths)Files.deleteIfExists(p);} Files.deleteIfExists(dir);}
        System.out.println("Crash recovery interprocess: "+checks+" assertions OK");
    }
}
