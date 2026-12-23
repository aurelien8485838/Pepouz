package android.content;
/** Host-only narrow API seam for BootReceiver, not an Android implementation. */
public abstract class Context {
    public abstract SharedPreferences getSharedPreferences(String name,int mode);
    public abstract <T> T getSystemService(Class<T> service);
    public abstract ComponentName startForegroundService(Intent intent);
}
