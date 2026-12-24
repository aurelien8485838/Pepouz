package android.app;
public class ApplicationExitInfo {
    public static final int REASON_CRASH=4, REASON_CRASH_NATIVE=5;
    private final long time; private final int reason;
    public ApplicationExitInfo(long time,int reason) { this.time=time; this.reason=reason; }
    public long getTimestamp() { return time; }
    public int getReason() { return reason; }
}
