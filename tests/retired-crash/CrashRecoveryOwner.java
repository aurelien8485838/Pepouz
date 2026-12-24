package fr.pepouz.app;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.io.IOException;

/** Single maintenance owner, invoked off the UI thread. A withdrawal request is
 * immediate in memory; durable acknowledgement is separate. All callers must
 * route through this owner. An already entered transport cannot be retracted. */
final class CrashRecoveryOwner {
    /** Candidate transport must check cancellation before any network operation.
     * A request already handed to the OS cannot be recalled. */
    interface CancellableTransport {
        void send(byte[] payload, BooleanSupplier cancelled) throws IOException;
    }
    enum Withdrawal { PENDING, CONFIRMED, FAILED }
    private final AtomicBoolean blocked = new AtomicBoolean(true);
    private final CrashRecovery recovery;
    private boolean withdrawalPending;
    private volatile Withdrawal withdrawal = Withdrawal.CONFIRMED;

    CrashRecoveryOwner(CrashRecovery.Store store, CrashRecovery.History history,
                       CrashReports.Transport transport, int version) {
        this(store, history, transport == null ? null : (payload, cancelled) -> {
            if (cancelled.getAsBoolean()) throw new IOException("Consent withdrawn");
            transport.send(payload);
        }, version, true);
    }
    static CrashRecoveryOwner cancellable(CrashRecovery.Store store, CrashRecovery.History history,
                                          CancellableTransport transport, int version) {
        return new CrashRecoveryOwner(store, history, transport, version, true);
    }
    private CrashRecoveryOwner(CrashRecovery.Store store, CrashRecovery.History history,
                               CancellableTransport transport, int version, boolean candidate) {
        if (history == null) throw new IllegalArgumentException();
        recovery = new CrashRecovery(store, new CrashRecovery.History() {
            @Override public CrashExitWindow.Exit[] read() throws IOException {
                if (blocked.get() || Thread.currentThread().isInterrupted()) throw new IOException("Consent withdrawn");
                return history.read();
            }
            @Override public boolean requiresBoundaryEvidence() { return history.requiresBoundaryEvidence(); }
        }, transport == null ? null : payload -> {
            // Admission and withdrawal have a single linearization point. The
            // guard never covers I/O. A cooperative adapter rechecks at I/O boundaries.
            synchronized (blocked) {
                if (blocked.get() || Thread.currentThread().isInterrupted()) throw new IOException("Consent withdrawn");
            }
            transport.send(payload, () -> blocked.get() || Thread.currentThread().isInterrupted());
        }, version);
    }
    // UI-safe: no disk, network or wait for maintenance. No success claim here.
    void requestWithdrawal() {
        synchronized (blocked) {
            withdrawalPending = true;
            withdrawal = Withdrawal.PENDING;
            blocked.set(true);
        }
    }
    Withdrawal withdrawal() { return withdrawal; }
    // Advisory only: maintain() still rechecks the consent before any I/O.
    boolean sessionEnabled() { return !blocked.get(); }
    // Worker only. Failed commits may be retried without restoring permission.
    synchronized Withdrawal finishWithdrawal() {
        synchronized (blocked) { if (!withdrawalPending) return withdrawal; }
        boolean ok = recovery.revoke();
        synchronized (blocked) {
            withdrawalPending = !ok;
            withdrawal = ok ? Withdrawal.CONFIRMED : Withdrawal.FAILED;
            return withdrawal;
        }
    }
    synchronized boolean confirm(long now, boolean earlier) {
        synchronized (blocked) {
            if (withdrawalPending) return false;
            blocked.set(true);
        }
        boolean ok = recovery.confirm(now, earlier);
        synchronized (blocked) {
            if (!ok || withdrawalPending) return false;
            blocked.set(false);
            return true;
        }
    }
    synchronized CrashRecovery.Result maintain(long now) {
        if (blocked.get() || Thread.currentThread().isInterrupted()) return CrashRecovery.Result.DISABLED;
        return recovery.recover(now);
    }
}
