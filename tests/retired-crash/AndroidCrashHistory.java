package fr.pepouz.app;

import android.annotation.TargetApi;
import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import android.os.Looper;
import java.io.IOException;
import java.util.List;

/** Candidate adapter: no runtime registration. Call only via CrashRecoveryOwner,
 * off the main thread after explicit consent. No trace, description, PID or name read. */
final class AndroidCrashHistory implements CrashRecovery.History {
    private final Context context;
    AndroidCrashHistory(Context context) {
        if (context == null) throw new IllegalArgumentException("Context required");
        this.context = context.getApplicationContext();
        if (this.context == null) throw new IllegalArgumentException("Application context required");
    }
    @Override public boolean requiresBoundaryEvidence() { return true; }
    @Override public CrashExitWindow.Exit[] read() throws IOException {
        if (Build.VERSION.SDK_INT < 30) throw new IOException("Exit history unavailable");
        if (Looper.myLooper() == Looper.getMainLooper()) throw new IOException("Worker required");
        return Api30.read(context);
    }
    @TargetApi(30)
    private static final class Api30 {
        static CrashExitWindow.Exit[] read(Context context) throws IOException {
            try {
                ActivityManager manager = context.getSystemService(ActivityManager.class);
                String ownPackage = context.getPackageName();
                if (manager == null || ownPackage == null || ownPackage.isEmpty()) throw new IOException("Exit history unavailable");
                List<ApplicationExitInfo> records = manager.getHistoricalProcessExitReasons(ownPackage, 0, CrashExitWindow.LIMIT);
                if (records == null || records.size() > CrashExitWindow.LIMIT) throw new IOException("Invalid exit history");
                CrashExitWindow.Exit[] exits = new CrashExitWindow.Exit[records.size()];
                for (int i = 0; i < exits.length; i++) {
                    ApplicationExitInfo record = records.get(i);
                    if (record == null) throw new IOException("Invalid exit record");
                    int reason = record.getReason();
                    // Retain only the two allowed crash categories and an ignored sentinel.
                    int kind = reason == ApplicationExitInfo.REASON_CRASH ? CrashExitWindow.JAVA
                        : reason == ApplicationExitInfo.REASON_CRASH_NATIVE ? CrashExitWindow.NATIVE : 0;
                    exits[i] = new CrashExitWindow.Exit(record.getTimestamp(), kind);
                }
                return exits;
            } catch (RuntimeException e) {
                // No platform exception message/cause retained: it may contain private metadata.
                throw new IOException("Exit history unavailable");
            }
        }
    }
}
