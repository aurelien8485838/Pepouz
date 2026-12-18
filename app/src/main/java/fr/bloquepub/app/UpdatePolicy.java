package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Set;

/** Offline, bounded policy shared by downloading, caching and installing an update. */
final class UpdatePolicy {
    static final String BASE = "https://github.com/aurelien8485838/Pepouze/releases/download/";
    static final String NAME = "BloquePub.apk";
    static final String OFFICIAL_PACKAGE = "fr.bloquepub.app";
    static final int MAX_APK = 5 * 1024 * 1024 - 1;
    private static int[] parts(String version) {
        if (version == null || !version.matches("(?:0|[1-9][0-9]{0,9})\\.(?:0|[1-9][0-9]{0,9})\\.(?:0|[1-9][0-9]{0,9})")) return null;
        String[] fields = version.split("\\.");
        try { return new int[]{Integer.parseInt(fields[0]), Integer.parseInt(fields[1]), Integer.parseInt(fields[2])}; }
        catch (NumberFormatException e) { return null; }
    }
    static boolean eligible(String pkg, String installed) {
        return OFFICIAL_PACKAGE.equals(pkg) && parts(installed) != null;
    }
    static boolean newer(String candidate, String installed) {
        int[] a = parts(candidate), b = parts(installed);
        if (a == null || b == null) return false;
        for (int i = 0; i < 3; i++) if (a[i] != b[i]) return a[i] > b[i];
        return false;
    }
    static final class Release {
        final String version, digest;
        final int size;
        private Release(String version, String digest, int size) {
            this.version = version; this.digest = digest; this.size = size;
        }
        String url() { return BASE + "v" + version + "/" + NAME; }
        String installPath() { return "/update/v" + version + "/" + digest + "/" + size + "/" + NAME; }
        boolean matchesInstallPath(String path) { return installPath().equals(path); }
        String receipt() { return version + "\n" + digest + "\n" + size + "\n"; }
        boolean same(Release other) { return other != null && receipt().equals(other.receipt()); }
    }
    static Release release(String tag, boolean draft, boolean prerelease, String name, String state,
                           String url, String digest, long size) throws IOException {
        if (tag == null || !tag.startsWith("v") || parts(tag.substring(1)) == null || draft || prerelease
                || !NAME.equals(name) || !"uploaded".equals(state) || !(BASE + tag + "/" + NAME).equals(url)
                || digest == null || !digest.matches("sha256:[0-9a-fA-F]{64}") || size <= 0 || size > MAX_APK)
            throw new IOException("Métadonnées de publication invalides");
        return new Release(tag.substring(1), digest.substring(7).toLowerCase(Locale.ROOT), (int) size);
    }
    /** A verified pending update is a local floor, not a durable release ledger. */
    static void checkPending(Release pending, Release candidate) throws IOException {
        if (candidate == null) throw new IOException("Publication absente");
        if (pending == null || candidate.same(pending)) return;
        if (!newer(candidate.version, pending.version))
            throw new IOException("Publication antérieure ou contradictoire à la mise à jour vérifiée");
    }
    static Release receipt(byte[] data) throws IOException {
        if (data.length > 256) throw new IOException("Reçu trop long");
        String[] s = new String(data, StandardCharsets.US_ASCII).split("\n", -1);
        if (s.length != 4 || !s[3].isEmpty() || !s[2].matches("[1-9][0-9]{0,6}")) throw new IOException("Reçu invalide");
        return release("v" + s[0], false, false, NAME, "uploaded", BASE + "v" + s[0] + "/" + NAME, "sha256:" + s[1], Long.parseLong(s[2]));
    }
    static boolean identity(Release r, String currentPackage, String nextPackage,
                            String currentVersion, String nextVersion, long currentCode, long nextCode,
                            Set<String> currentSigners, Set<String> nextSigners) {
        return r != null && eligible(currentPackage, currentVersion) && currentPackage.equals(nextPackage)
                && r.version.equals(nextVersion) && newer(nextVersion, currentVersion)
                && currentCode > 0 && nextCode > currentCode
                && currentSigners != null && !currentSigners.isEmpty() && currentSigners.equals(nextSigners);
    }
    static boolean matches(File file, Release r) throws Exception {
        if (r == null || !file.isFile() || file.length() != r.size) return false;
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        int total = 0;
        try (InputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[8192];
            for (;;) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException();
                int n = in.read(buf);
                if (n == -1) break;
                if (n <= 0 || n > r.size - total) return false;
                total += n; sha.update(buf, 0, n);
            }
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte x : sha.digest()) hex.append(String.format(Locale.ROOT, "%02x", x & 255));
        return total == r.size && MessageDigest.isEqual(hex.toString().getBytes(StandardCharsets.US_ASCII), r.digest.getBytes(StandardCharsets.US_ASCII));
    }
}
