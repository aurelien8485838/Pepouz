package android.app;
public class ActivityManager {
    public java.util.List<ApplicationExitInfo> records=java.util.List.of();
    public int calls, pid, limit; public String packageName; public boolean fail;
    public java.util.List<ApplicationExitInfo> getHistoricalProcessExitReasons(String pkg,int pid,int limit) {
        calls++; this.packageName=pkg; this.pid=pid; this.limit=limit;
        if(fail) throw new SecurityException("private metadata");
        return records;
    }
}
