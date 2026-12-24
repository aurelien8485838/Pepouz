package fr.pepouz.app;

/** Candidate maintenance entry point. Production has no qualified collector and
 * deliberately installs no owner. No scheduling, file access or history in that state.
 * An eventual owner must be shared with the explicit consent UI, never recreated by a job. */
final class CrashMaintenance {
    private static final long PERIOD_MS = 6 * 3600000L;
    private final CrashRecoveryOwner owner;
    private long lastAttempt = -1;
    CrashMaintenance(CrashRecoveryOwner owner) { this.owner = owner; }
    synchronized CrashRecovery.Result run(int job, long wallNow, long elapsedNow) {
        if (owner == null || !owner.sessionEnabled() || job != RefreshPlan.FILTER || wallNow <= 0 || elapsedNow < 0
                || Thread.currentThread().isInterrupted()) return CrashRecovery.Result.DISABLED;
        // A monotonic-clock anomaly must not accelerate reporting.
        if (lastAttempt >= 0 && (elapsedNow < lastAttempt || elapsedNow - lastAttempt < PERIOD_MS))
            return CrashRecovery.Result.DISABLED;
        // Reserve before any I/O, including a failed or empty attempt.
        lastAttempt = elapsedNow;
        try { return owner.maintain(wallNow); }
        catch (RuntimeException unavailable) { return CrashRecovery.Result.FAILED; }
    }
}
