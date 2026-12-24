package fr.pepouz.app;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Candidate durable consent window in an existing app-private directory.
 * V2 candidate: all participants must use this store and the same private lock path; never unlink the lock file during operation. No exit events or navigation data. Disk state alone
 * never grants consent. No Android registration or transport. */
final class CrashRecoveryLockedStore implements CrashRecovery.Store {
    private static final int MAGIC = 0x50435232, SIZE = 41;
    interface Publisher { void move(Path from, Path to) throws IOException; }
    private final Path path;
    private boolean held;
    // POSIX locks may be released by closing another descriptor in the same process.
    private static final java.util.concurrent.locks.ReentrantLock JVM_GATE = new java.util.concurrent.locks.ReentrantLock();
    @Override public boolean tracksOwner() { return true; }
    @Override public synchronized <T> T transaction(Action<T> action) throws IOException {
        if (JVM_GATE.isHeldByCurrentThread() || !JVM_GATE.tryLock()) throw new IOException("Recovery busy");
        Path lock = path.resolveSibling(path.getFileName() + ".lock");
        try (FileChannel channel = FileChannel.open(lock, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             java.nio.channels.FileLock guard = channel.tryLock()) {
            if (guard == null) throw new IOException("Recovery busy");
            held = true;
            try { return action.run(); } finally { held = false; }
        } catch (java.nio.channels.OverlappingFileLockException e) { throw new IOException("Recovery busy", e); }
        finally { JVM_GATE.unlock(); }
    }
    private void requireLock() throws IOException { if (!held) throw new IOException("Recovery transaction required"); }
    private final Publisher publisher;
    CrashRecoveryLockedStore(Path path) {
        this(path, (from, to) -> Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING));
    }
    CrashRecoveryLockedStore(Path path, Publisher publisher) {
        this.path = path.toAbsolutePath().normalize(); this.publisher = publisher;
        if (this.path.getParent() == null || publisher == null) throw new IllegalArgumentException();
    }
    private static byte[] hash(byte[] bytes) {
        try { return MessageDigest.getInstance("SHA-256").digest(bytes); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    @Override public synchronized CrashRecovery.Window read() throws IOException {
        requireLock();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS))) {
            byte[] raw = new byte[SIZE], digest = new byte[32];
            in.readFully(raw); in.readFully(digest);
            if (in.read() != -1 || !MessageDigest.isEqual(hash(raw), digest)) throw new IOException("Invalid recovery snapshot");
            ByteBuffer b = ByteBuffer.wrap(raw);
            if (b.getInt() != MAGIC) throw new IOException("Invalid recovery schema");
            int enabled = b.get(), version = b.getInt(); long consent = b.getLong(), consumed = b.getLong();
            long hi = b.getLong(), lo = b.getLong();
            if (enabled == 0 && version == 0 && consent == 0 && consumed == 0 && hi == 0 && lo == 0) return null;
            CrashRecovery.Window w = new CrashRecovery.Window(version, consent, consumed, new java.util.UUID(hi, lo));
            if (enabled != 1 || !w.valid() || (hi == 0 && lo == 0)) throw new IOException("Invalid recovery window");
            return w;
        } catch (NoSuchFileException absent) { return null; }
    }
    @Override public synchronized void commit(CrashRecovery.Window w) throws IOException {
        requireLock();
        if (w != null && (!w.valid() || w.owner == null || w.owner.equals(new java.util.UUID(0,0)))) throw new IOException("Invalid recovery window");
        byte[] raw = ByteBuffer.allocate(SIZE).putInt(MAGIC).put((byte)(w == null ? 0 : 1))
            .putInt(w == null ? 0 : w.version).putLong(w == null ? 0 : w.consentAt)
            .putLong(w == null ? 0 : w.consumedThrough).putLong(w == null ? 0 : w.owner.getMostSignificantBits()).putLong(w == null ? 0 : w.owner.getLeastSignificantBits()).array();
        Path parent = path.getParent();
        Path temp = Files.createTempFile(parent, ".crash-recovery-", ".tmp");
        try {
            try (FileOutputStream stream = new FileOutputStream(temp.toFile())) {
                stream.write(raw); stream.write(hash(raw)); stream.flush(); stream.getFD().sync();
            }
            publisher.move(temp, path);
            try (FileChannel dir = FileChannel.open(parent, StandardOpenOption.READ)) { dir.force(true); }
        } finally { Files.deleteIfExists(temp); }
    }
}
