package fr.pepouz.app;
/** Production native API: one engine per owner thread, four slots per engine. */
public final class MultiTcp {
    static { System.loadLibrary("pepouz_tcp"); }
    private MultiTcp() {}
    public static native int start(int family,long seed);
    public static native int stop();
    public static native int offer(byte[] packet);
    public static native int poll(long millis);
    public static native byte[] take();
    public static native int state(int slot);
    public static native byte[] read(int slot);
    public static native int write(int slot,byte[] chunk);
    public static native int abort(int slot);
    public static native int relisten(int slot);
    public static native int finish(int slot);
}
