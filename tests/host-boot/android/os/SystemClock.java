package android.os;
/** Host-only elapsed clock. */
public final class SystemClock {
    public static long elapsedRealtime(){return System.nanoTime()/1_000_000L;}
}
