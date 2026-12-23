package fr.bloquepub.app;

import android.content.*;
import android.content.pm.*;
import android.os.Build;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

final class Updates {
    static final String API = "https://api.github.com/repos/aurelien8485838/Pepouze/releases/latest";
    private static final Object DOWNLOAD = new Object();
    static File apk(Context c) { return new File(c.getFilesDir(), "update.apk"); }
    private static File receipt(Context c) { return new File(c.getFilesDir(), "update.receipt"); }
    private static File partial(Context c) { return new File(c.getFilesDir(), "update.part.apk"); }
    private static File partialReceipt(Context c) { return new File(c.getFilesDir(), "update.receipt.part"); }
    static long version(PackageInfo p) { return Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode; }
    static Set<String> signatures(PackageInfo p) {
        Set<String> s = new HashSet<>();
        Signature[] a = Build.VERSION.SDK_INT >= 28 ? (p.signingInfo == null ? null : p.signingInfo.getApkContentsSigners()) : p.signatures;
        if (a != null) for (Signature x : a) s.add(x.toCharsString());
        return s;
    }
    private static boolean valid(Context c, File f, UpdatePolicy.Release r) {
        try {
            // Hash before parsing the archive; never parse unverified network bytes.
            if (!UpdatePolicy.OFFICIAL_PACKAGE.equals(c.getPackageName()) || !UpdatePolicy.matches(f, r)) return false;
            // Android 9 reads the certificates of an archive only when the older flag is present as well:
            // without it, every update was refused there.
            int flags = PackageManager.GET_SIGNATURES | (Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : 0);
            PackageManager pm = c.getPackageManager();
            PackageInfo current = pm.getPackageInfo(c.getPackageName(), flags), next = pm.getPackageArchiveInfo(f.getPath(), flags);
            return next != null && UpdatePolicy.identity(r, c.getPackageName(), next.packageName,
                    current.versionName, next.versionName, version(current), version(next), signatures(current), signatures(next));
        } catch (Exception e) { return false; }
    }
    private static UpdatePolicy.Release saved(Context c) {
        try { return UpdatePolicy.receipt(Net.read(new FileInputStream(receipt(c)), 256)); }
        catch (Exception e) { return null; }
    }
    static synchronized boolean ready(Context c) { return verifiedUri(c) != null; }
    static synchronized Uri verifiedUri(Context c) {
        if (c == null) return null;
        UpdatePolicy.Release r = saved(c);
        return valid(c, apk(c), r) ? ApkProvider.uri(r) : null;
    }
    // Metadata alone is not verification. The content is revalidated at every open.
    static synchronized UpdatePolicy.Release offered(Context c, Uri u) {
        if (c == null || u == null) return null;
        UpdatePolicy.Release r = saved(c);
        return r != null && r.matchesInstallPath(u.getEncodedPath()) && ApkProvider.uri(r).equals(u) ? r : null;
    }
    static synchronized ParcelFileDescriptor openVerified(Context c, Uri u) throws FileNotFoundException {
        UpdatePolicy.Release r = offered(c, u);
        if (r == null || !valid(c, apk(c), r)) throw new FileNotFoundException("APK non vérifié ou remplacé");
        // Same monitor as promotion: validation and descriptor refer to the same file.
        return ParcelFileDescriptor.open(apk(c), ParcelFileDescriptor.MODE_READ_ONLY);
    }
    private static void remove(File f) throws IOException {
        if (f.exists() && !f.delete()) throw new IOException("Suppression impossible");
    }
    private static void invalidate(Context c) throws IOException {
        UpdatePolicy.Release old = saved(c);
        // Remove the authority to serve the file before best-effort platform cleanup.
        // Even if revocation fails, offered() now rejects every old URI.
        remove(receipt(c));
        Notifications.clearUpdate(c);
        if (old != null) revoke(c, ApkProvider.uri(old));
        revoke(c, ApkProvider.LEGACY_URI);
        remove(apk(c));
    }
    private static void revoke(Context c, Uri u) {
        try { c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION); }
        catch (RuntimeException ignored) { /* no receipt means no new file access */ }
    }
    private static final java.util.concurrent.atomic.AtomicBoolean cleanupPending=new java.util.concurrent.atomic.AtomicBoolean();
    static void cleanupAsync(Context context){
        if(!cleanupPending.compareAndSet(false,true))return;
        try{
            Context app=context.getApplicationContext();
            new Thread(()->{try{cleanup(app);}finally{cleanupPending.set(false);}},"bp-update-cleanup").start();
        }catch(RuntimeException unavailable){cleanupPending.set(false);}
        catch(Error failure){cleanupPending.set(false);throw failure;}
    }
    static void cleanup(Context c) {
        synchronized (DOWNLOAD) {
            synchronized (Updates.class) {
                partial(c).delete(); partialReceipt(c).delete();
                if (!ready(c)) try { invalidate(c); } catch (IOException ignored) { /* remains unservable */ }
            }
        }
    }
    private static String string(JSONObject o, String key) throws JSONException {
        Object value = o.get(key);
        if (!(value instanceof String)) throw new JSONException("Champ invalide: " + key);
        return (String) value;
    }
    private static boolean bool(JSONObject o, String key) throws JSONException {
        Object value = o.get(key);
        if (!(value instanceof Boolean)) throw new JSONException("Champ invalide: " + key);
        return (Boolean) value;
    }
    private static long integer(JSONObject o, String key) throws JSONException {
        Object value = o.get(key);
        if (!(value instanceof Integer) && !(value instanceof Long)) throw new JSONException("Champ invalide: " + key);
        return ((Number) value).longValue();
    }
    static String check(Context c,java.util.function.BooleanSupplier unmetered) throws Exception {
        synchronized (DOWNLOAD) { return download(c,unmetered); }
    }
    private static String download(Context c,java.util.function.BooleanSupplier unmetered) throws Exception {
        String installed = c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName;
        // Never contact the production distribution channel from an experimental build.
        if (!UpdatePolicy.eligible(c.getPackageName(), installed)) return "Mise à jour indisponible pour l’instant.";
        HttpsURLConnection con;
        Net.Budget metadataBudget = new Net.Budget(15000);
        try { con = Net.get(API, false, metadataBudget); }
        catch (Net.HttpStatusException e) {
            if (e.status == 404) return "Vous avez la dernière version.";
            throw e;
        }
        JSONObject json;
        try { json = new JSONObject(new String(Net.read(Net.body(con, metadataBudget, 1024 * 1024), 1024 * 1024), StandardCharsets.UTF_8)); }
        finally { con.disconnect(); }
        String tag = string(json, "tag_name");
        if (bool(json, "draft") || bool(json, "prerelease")) return "Vous avez la dernière version.";
        if (!tag.startsWith("v") || !UpdatePolicy.newer(tag.substring(1), installed)) return "Vous avez la dernière version.";
        JSONArray assets = json.getJSONArray("assets");
        JSONObject asset = null;
        for (int i = 0; i < assets.length(); i++) {
            JSONObject a = assets.getJSONObject(i);
            if (UpdatePolicy.NAME.equals(string(a, "name"))) {
                if (asset != null) throw new IOException("APK officiel dupliqué");
                asset = a;
            }
        }
        if (asset == null) return "Mise à jour indisponible pour l’instant.";
        // GitHub API digest required: no downgrade to an unbound checksum sidecar.
        UpdatePolicy.Release r = UpdatePolicy.release(tag, false, false, string(asset, "name"), string(asset, "state"),
                string(asset, "browser_download_url"), string(asset, "digest"), integer(asset, "size"));
        synchronized (Updates.class) {
            UpdatePolicy.Release pending = saved(c);
            boolean pendingValid = valid(c, apk(c), pending);
            UpdatePolicy.checkPending(pendingValid ? pending : null, r);
            if (pendingValid && r.same(pending)) {
                return "Nouvelle version prête.";
            }
            if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException();
            // Preserve a verified pending update until the replacement passes all checks.
            if (!pendingValid) invalidate(c);
        }
        // Metadata is small; defer the APK transfer unless the current network is non-metered.
        // Check at the transfer boundary even if the scheduler originally selected Wi-Fi.
        if(!unmetered.getAsBoolean())return "Nouvelle version trouvée. Elle arrivera en Wi-Fi.";
        File tmp = partial(c), proof = partialReceipt(c);
        remove(tmp); remove(proof);
        try {
            Net.Budget downloadBudget = new Net.Budget(60000);
            con = Net.get(r.url(), true, downloadBudget);
            try {
                try (InputStream in = Net.body(con, downloadBudget, r.size); FileOutputStream out = new FileOutputStream(tmp)) {
                    Net.copy(in, out, r.size); out.getFD().sync();
                }
            } finally { con.disconnect(); }
            if (!valid(c, tmp, r)) throw new IOException("Empreinte, signature, paquet ou version invalide");
            try (FileOutputStream out = new FileOutputStream(proof)) {
                out.write(r.receipt().getBytes(StandardCharsets.US_ASCII)); out.getFD().sync();
            }
            synchronized (Updates.class) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException();
                UpdatePolicy.Release pending = saved(c);
                UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);
                invalidate(c);
                // No receipt until the APK is in place; a crash between renames fails closed.
                if (!tmp.renameTo(apk(c))) throw new IOException("Enregistrement APK impossible");
                if (!proof.renameTo(receipt(c))) { apk(c).delete(); throw new IOException("Enregistrement du reçu impossible"); }
                Notifications.update(c);
            }
            return "Nouvelle version prête.";
        } finally { tmp.delete(); proof.delete(); }
    }
}
