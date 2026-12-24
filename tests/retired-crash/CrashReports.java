package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Candidate-only crash-report policy. No runtime registration or network endpoint.
 * The future adapter must commit snapshots atomically and never persist raw exceptions.
 * All operations are serialized by the owning maintenance worker, not a crash handler. */
final class CrashReports {
    static final long LOCAL_TTL_MS = 24 * 60 * 60 * 1000L;
    static final int MAX_COUNT = 255;
    // Closed vocabulary: never accept Throwable, stack trace, message or user input.
    enum Kind { UNCAUGHT_JAVA, NATIVE_FAILURE }
    enum Result { DISABLED, EMPTY, DISCARDED, SENT, FAILED }
    static final class State {
        final boolean consent;
        final long firstSeen;
        final int version, javaCount, nativeCount;
        State(boolean consent, long firstSeen, int version, int javaCount, int nativeCount) {
            this.consent=consent; this.firstSeen=firstSeen; this.version=version;
            this.javaCount=javaCount; this.nativeCount=nativeCount;
        }
        static State off() { return new State(false, 0, 0, 0, 0); }
        static State on() { return new State(true, 0, 0, 0, 0); }
        boolean valid() {
            return javaCount >= 0 && javaCount <= MAX_COUNT && nativeCount >= 0 && nativeCount <= MAX_COUNT
                && (empty() ? firstSeen == 0 && version == 0 : consent && firstSeen > 0 && version > 0);
        }
        boolean empty() { return javaCount == 0 && nativeCount == 0; }
        boolean fresh(long now, int currentVersion) {
            return !empty() && version == currentVersion && now >= firstSeen && now - firstSeen < LOCAL_TTL_MS;
        }
    }
    interface Store {
        State read() throws IOException;
        /** Must replace the entire snapshot atomically and report failure. */
        void commit(State state) throws IOException;
    }
    /** Only a separately qualified adapter may be supplied. No default implementation. */
    interface Transport { void send(byte[] payload) throws IOException; }
    private final Store store;
    private final Transport transport;
    private final int versionCode;
    private boolean fault;
    // Candidate: an old disk opt-in never authorizes a new controller.
    private boolean sessionAuthorized;
    CrashReports(Store store, Transport transport, int versionCode) {
        if (store == null || versionCode <= 0) throw new IllegalArgumentException();
        this.store = store; this.transport = transport; this.versionCode = versionCode;
    }
    private State read() throws IOException {
        State s = store.read();
        if (s == null) return State.off();
        if (!s.valid()) throw new IOException("Invalid crash report state");
        return s;
    }
    /** Consent must be obtained explicitly for this schema by the future UI. A null
     * transport means unqualified infrastructure: never enable or collect. */
    synchronized boolean consent(boolean enabled) {
        if (!enabled) sessionAuthorized = false;
        if (enabled && (transport == null || fault)) return false;
        try {
            if (enabled) {
                if (!sessionAuthorized) {
                    // Discard any aggregate from a previous controller, even after failed revocation.
                    store.commit(State.on());
                    sessionAuthorized = true;
                }
            } else store.commit(State.off());
            return true;
        } catch (IOException | RuntimeException e) { fault = true; return false; }
    }
    synchronized boolean record(Kind kind, long now) {
        if (fault || !sessionAuthorized || transport == null || kind == null || now <= 0) return false;
        try {
            State s = read();
            if (!s.consent) return false;
            if (!s.fresh(now, versionCode)) s = State.on();
            int j = s.javaCount, n = s.nativeCount;
            if ((kind == Kind.UNCAUGHT_JAVA ? j : n) == MAX_COUNT) return true;
            if (kind == Kind.UNCAUGHT_JAVA) j = Math.min(MAX_COUNT, j + 1);
            else n = Math.min(MAX_COUNT, n + 1);
            store.commit(new State(true, s.empty() ? now : s.firstSeen, versionCode, j, n));
            return true;
        } catch (IOException | RuntimeException e) { fault = true; return false; }
    }
    /** Local maintenance, independent of network availability. Never creates a consent.
     * A stale aggregate is removed even if a transport is not configured. */
    synchronized boolean purge(long now) {
        if (fault || now <= 0) return false;
        try {
            State s = read();
            if (!s.empty() && !s.fresh(now, versionCode)) store.commit(State.on());
            return true;
        } catch (IOException | RuntimeException e) { fault = true; return false; }
    }
    /** At-most-one send attempt per aggregate: consume durably before sending.
     * Losing a report is preferable to repeated uploads. Revocation serializes with
     * the bounded transport; it cannot retract a report already sent. */
    synchronized Result flush(long now) {
        if (fault || !sessionAuthorized || transport == null) return Result.DISABLED;
        try {
            State s = read();
            if (!s.consent) return Result.DISABLED;
            if (s.empty()) return Result.EMPTY;
            store.commit(State.on());
            if (!s.fresh(now, versionCode)) return Result.DISCARDED;
            try {
                transport.send(payload(versionCode, s));
                return Result.SENT;
            } catch (IOException | RuntimeException e) { return Result.FAILED; }
        } catch (IOException | RuntimeException e) { fault = true; return Result.FAILED; }
    }
    private static byte[] payload(int versionCode, State s) {
        return ("{\"schema\":1,\"versionCode\":" + versionCode + ",\"java\":" + s.javaCount
            + ",\"native\":" + s.nativeCount + "}").getBytes(StandardCharsets.US_ASCII);
    }
}
