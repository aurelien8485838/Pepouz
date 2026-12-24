package fr.pepouz.app;

import android.content.Context;
import java.io.IOException;

/** Private, versioned single-snapshot storage. Not instantiated in the candidate app.
 * Call off the main thread; a failed commit is never a confirmed consent change. */
final class LocalCrashReportStore implements CrashReports.Store {
    private static final String FILE = "crash_report_policy";
    private static final String KEY = "state_v1";
    private final Context app;
    LocalCrashReportStore(Context app) { this.app = app; }

    public CrashReports.State read() throws IOException {
        try {
            String raw = app.getSharedPreferences(FILE, 0).getString(KEY, null);
            if (raw == null) return CrashReports.State.off();
            // Fixed schema, exact canonical encoding, bounded before splitting.
            if (raw.length() > 64) throw new IOException("Invalid report snapshot");
            String[] parts = raw.split(":", -1);
            if (parts.length != 5 || !(parts[0].equals("0") || parts[0].equals("1")))
                throw new IOException("Invalid report snapshot");
            CrashReports.State state = new CrashReports.State(parts[0].equals("1"), Long.parseLong(parts[1]),
                    Integer.parseInt(parts[2]), Integer.parseInt(parts[3]), Integer.parseInt(parts[4]));
            if (!state.valid() || !raw.equals(encode(state))) throw new IOException("Invalid report snapshot");
            return state;
        } catch (RuntimeException e) { throw new IOException("Report storage unavailable"); }
    }
    public void commit(CrashReports.State state) throws IOException {
        if (state == null || !state.valid()) throw new IOException("Invalid report snapshot");
        try {
            if (!app.getSharedPreferences(FILE, 0).edit().putString(KEY, encode(state)).commit())
                throw new IOException("Report storage not confirmed");
        } catch (RuntimeException e) { throw new IOException("Report storage unavailable"); }
    }
    private static String encode(CrashReports.State s) {
        return (s.consent ? "1" : "0") + ":" + s.firstSeen + ":" + s.version + ":" + s.javaCount + ":" + s.nativeCount;
    }
}
