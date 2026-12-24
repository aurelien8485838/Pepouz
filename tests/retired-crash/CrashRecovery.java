package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Candidate recovery policy; no Android registration. One serialized owner per store.
 * Disk state alone never authorizes observing history or sending it. */
final class CrashRecovery {
    enum Result { DISABLED, EMPTY, AMBIGUOUS, SENT, FAILED }
    static final class Window {
        final int version;
        final long consentAt, consumedThrough;
        final java.util.UUID owner;
        Window(int version, long consentAt, long consumedThrough) {
            this(version, consentAt, consumedThrough, null);
        }
        Window(int version, long consentAt, long consumedThrough, java.util.UUID owner) {
            this.version = version; this.consentAt = consentAt; this.consumedThrough = consumedThrough; this.owner = owner;
        }
        boolean valid() { return version > 0 && consentAt > 0 && consumedThrough >= consentAt; }
    }
    interface Store {
        interface Action<T> { T run() throws IOException; }
        default <T> T transaction(Action<T> action) throws IOException { synchronized (this) { return action.run(); } }
        default boolean tracksOwner() { return false; }
        Window read() throws IOException;
        // Null means disabled. Commit must be atomic, durable, and report errors.
        void commit(Window window) throws IOException;
    }
    interface History {
        CrashExitWindow.Exit[] read() throws IOException;
        // Android's ring buffer may lose older entries even below the requested limit.
        default boolean requiresBoundaryEvidence() { return false; }
    }
    private final Store store;
    private final History history;
    private final CrashReports.Transport transport;
    private final int version;
    private boolean authorized, fault;
    private java.util.UUID owner;
    CrashRecovery(Store store, History history, CrashReports.Transport transport, int version) {
        if (store == null || history == null || version <= 0) throw new IllegalArgumentException();
        this.store = store; this.history = history; this.transport = transport; this.version = version;
    }
    // Explicit confirmation in THIS process, including permission to recover earlier events.
    // A previous window may be resumed only if the user explicitly chooses this.
    synchronized boolean confirm(long now, boolean recoverEarlier) {
        if (fault || transport == null || now <= 0) return false;
        authorized = false;
        try {
            return store.transaction(() -> {
                Window old = store.read();
                if (old != null && !old.valid()) throw new IOException("Invalid window");
                Window next = recoverEarlier && old != null && old.version == version && now >= old.consumedThrough
                    ? old : new Window(version, now, now);
                owner = java.util.UUID.randomUUID();
                store.commit(new Window(next.version, next.consentAt, next.consumedThrough, owner));
                authorized = true;
                return true;
            });
        } catch (IOException | RuntimeException e) { fault = true; return false; }
    }
    synchronized boolean revoke() {
        authorized = false;
        try { return store.transaction(() -> { store.commit(null); return true; }); }
        catch (IOException | RuntimeException e) { fault = true; return false; }
    }
    synchronized Result recover(long now) {
        if (!authorized || fault || transport == null) return Result.DISABLED;
        try {
            return store.transaction(() -> {
                Window w = store.read();
                if (store.tracksOwner() && (w == null || !java.util.Objects.equals(owner, w.owner))) {
                    authorized = false;
                    return Result.DISABLED;
                }
                if (w == null || !w.valid() || w.version != version || now < w.consumedThrough) {
                    authorized = false;
                    store.commit(null);
                    return Result.DISABLED;
                }
                // No read of system history before confirmed consent and valid version/window.
                CrashExitWindow.Exit[] exits = history.read();
                CrashExitWindow.Counts c = CrashExitWindow.classify(exits, w.consentAt, w.consumedThrough, now);
                if (c != null && history.requiresBoundaryEvidence()) {
                    long lower = Math.max(w.consumedThrough, now - CrashReports.LOCAL_TTL_MS);
                    if (exits.length == 0 || exits[exits.length - 1].time > lower) return Result.AMBIGUOUS;
                }
                if (c == null) return Result.AMBIGUOUS;
                // Commit before sending, including empty windows. Never retry a consumed aggregate.
                store.commit(new Window(version, w.consentAt, now, owner));
                if (c.javaCount == 0 && c.nativeCount == 0) return Result.EMPTY;
                byte[] payload = ("{\"schema\":1,\"versionCode\":" + version + ",\"java\":" + c.javaCount
                        + ",\"native\":" + c.nativeCount + "}").getBytes(StandardCharsets.US_ASCII);
                try { transport.send(payload); return Result.SENT; }
                catch (IOException | RuntimeException e) { return Result.FAILED; }
            });
        } catch (IOException | RuntimeException e) { fault = true; authorized = false; return Result.FAILED; }
    }
}
