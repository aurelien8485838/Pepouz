package fr.pepouz.app;

/** Candidate, pure classification of OS exit metadata. Never reads a trace or description.
 * A complete, independently consented observation window is required. The caller must
 * durably consume the window before transfer. Not registered with Android. */
final class CrashExitWindow {
    static final int LIMIT = 64;
    static final int JAVA = 4, NATIVE = 5; // ApplicationExitInfo reason constants, API 30+
    static final class Exit {
        final long time;
        final int reason;
        Exit(long time, int reason) { this.time = time; this.reason = reason; }
    }
    static final class Counts {
        final int javaCount, nativeCount;
        Counts(int j, int n) { javaCount = j; nativeCount = n; }
    }
    /** Null means ambiguous/unusable history; no data may be transmitted. The exclusive
     * lower bound is the later of consent and the durable last consumed window. */
    static Counts classify(Exit[] newestFirst, long consentAt, long consumedThrough, long now) {
        if (newestFirst == null || newestFirst.length > LIMIT || consentAt <= 0
                || consumedThrough < consentAt || now < consumedThrough) return null;
        long lower = Math.max(consumedThrough, now - CrashReports.LOCAL_TTL_MS);
        int j = 0, n = 0;
        long previous = now;
        for (Exit exit : newestFirst) {
            if (exit == null || exit.time <= 0 || exit.time > previous) return null;
            previous = exit.time;
            if (exit.time <= lower) continue;
            if (exit.reason == JAVA) j++;
            else if (exit.reason == NATIVE) n++;
        }
        // A full result that never reaches the lower bound may be truncated.
        if (newestFirst.length == LIMIT && previous > lower) return null;
        return new Counts(j, n);
    }
    private CrashExitWindow() {}
}
