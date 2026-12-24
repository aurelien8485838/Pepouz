package fr.pepouz.experimental;
/** Experimental JNI API. Every call, including stop, must use the same event-loop thread.
 * Empty array means no data, null or -1 means error. Partial writes must be retried.
 * One native connection per thread; not used by the application APK. */
public final class NativeTcp {
    static {System.loadLibrary("pepouz_tcp");}
    public static native int start(int family,long randomSeed);
    public static native int stop();
    public static native int offer(byte[] packet);
    public static native int poll(long monotonicMillis);
    public static native byte[] take();
    public static native byte[] read();
    public static native int write(byte[] chunk);
    public static native int state(); // 0 handshake, 1 established, 2 peer FIN, 3 closing/closed
    public static native int abort();
    public static native int selfTest(int family);
    private NativeTcp(){}
}
