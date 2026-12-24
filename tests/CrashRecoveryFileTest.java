package fr.pepouz.app;
import java.io.IOException;
import java.nio.file.*;
public final class CrashRecoveryFileTest {
    private static int checks;
    private static void check(boolean b) { if (!b) throw new AssertionError("check " + checks); checks++; }
    interface Action { void run() throws IOException; }
    private static void fails(Action a) { try { a.run(); throw new AssertionError("expected failure"); } catch (IOException expected) { checks++; } }
    public static void main(String[] args) throws IOException {
        Path dir = Files.createTempDirectory("crash-recovery-test-"); Path file = dir.resolve("window");
        try {
            CrashRecoveryFile a = new CrashRecoveryFile(file);
            check(a.read() == null);
            a.commit(new CrashRecovery.Window(35,100,150));
            CrashRecovery.Window w = new CrashRecoveryFile(file).read();
            check(w.version == 35 && w.consentAt == 100 && w.consumedThrough == 150);
            fails(() -> a.commit(new CrashRecovery.Window(35,100,99)));
            check(a.read().consumedThrough == 150);
            CrashRecoveryFile failing = new CrashRecoveryFile(file,(from,to)->{throw new IOException("injected");});
            fails(() -> failing.commit(null)); check(a.read().consumedThrough == 150);
            try (java.util.stream.Stream<Path> paths = Files.list(dir)) { check(paths.count() == 1); }
            final int[] reads={0}, sends={0};
            CrashRecovery r = new CrashRecovery(new CrashRecoveryFile(file),()->{reads[0]++;return new CrashExitWindow.Exit[]{new CrashExitWindow.Exit(175,4)};},b->{sends[0]++;},35);
            check(r.recover(200)==CrashRecovery.Result.DISABLED && reads[0]==0);
            check(r.confirm(200,true)); check(r.recover(200)==CrashRecovery.Result.SENT);
            check(new CrashRecoveryFile(file).read().consumedThrough==200 && sends[0]==1);
            check(r.revoke()); check(new CrashRecoveryFile(file).read()==null);
            check(Files.size(file)==57);
            a.commit(new CrashRecovery.Window(35,100,150)); byte[] bytes=Files.readAllBytes(file);
            bytes[10]^=1; Files.write(file,bytes); fails(()->a.read());
            Files.write(file,new byte[58]); fails(()->a.read());
            Files.write(file,new byte[2]); fails(()->a.read());
            CrashRecovery invalid=new CrashRecovery(a,()->{throw new AssertionError("history read");},b->{throw new AssertionError("sent");},35);
            check(!invalid.confirm(200,true)); check(invalid.recover(200)==CrashRecovery.Result.DISABLED);
            a.commit(null); check(a.read()==null);
        } finally {
            try (DirectoryStream<Path> paths=Files.newDirectoryStream(dir)) { for(Path p:paths) Files.deleteIfExists(p); }
            Files.deleteIfExists(dir);
        }
        System.out.println("Crash recovery file: "+checks+" assertions OK");
    }
}
