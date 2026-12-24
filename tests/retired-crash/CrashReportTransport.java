package fr.pepouz.app;

import java.io.IOException;
import java.io.OutputStream;
import java.net.CookieHandler;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;

/** Candidate transport only. No configured endpoint or runtime registration.
 * The owning worker must be off the UI thread; budget is cooperative, not a hard I/O deadline. */
final class CrashReportTransport implements CrashReports.Transport {
    private static final Pattern SCHEMA = Pattern.compile("\\{\"schema\":1,\"versionCode\":([1-9][0-9]{0,9}),\"java\":(0|[1-9][0-9]{0,2}),\"native\":(0|[1-9][0-9]{0,2})\\}");
    private final URL endpoint;
    CrashReportTransport(String approvedEndpoint) throws IOException {
        try {
            URI uri = new URI(approvedEndpoint == null ? "" : approvedEndpoint);
            if (!"https".equals(uri.getScheme()) || uri.getHost()==null || uri.getRawQuery()!=null
                    || uri.getRawPath()==null || uri.getRawPath().isEmpty() || !uri.normalize().equals(uri))
                throw new IOException("Invalid report endpoint");
            endpoint=uri.toURL();
            if (!Net.secureEndpoint(endpoint)) throw new IOException("Invalid report endpoint");
        } catch (URISyntaxException | IllegalArgumentException e) { throw new IOException("Invalid report endpoint"); }
    }
    static boolean valid(byte[] payload) {
        if (payload==null || payload.length>80) return false;
        Matcher m=SCHEMA.matcher(new String(payload,StandardCharsets.US_ASCII));
        if (!m.matches()) return false;
        long version=Long.parseLong(m.group(1));
        int j=Integer.parseInt(m.group(2)), n=Integer.parseInt(m.group(3));
        return version<=Integer.MAX_VALUE && j<=CrashReports.MAX_COUNT && n<=CrashReports.MAX_COUNT && j+n>0;
    }
    @Override public void send(byte[] payload) throws IOException {
        send(payload, () -> false);
    }
    private static void checkCancellation(BooleanSupplier cancelled) throws IOException {
        if (Thread.currentThread().isInterrupted() || cancelled == null || cancelled.getAsBoolean()) throw new IOException("Consent withdrawn");
    }
    public void send(byte[] payload, BooleanSupplier cancelled) throws IOException {
        checkCancellation(cancelled);
        if (!valid(payload)) throw new IOException("Invalid report payload");
        // Never allow an application-wide cookie handler to attach browsing/session state.
        if (CookieHandler.getDefault()!=null)
            throw new IOException("Report transport unavailable");
        Net.Budget budget=new Net.Budget(12000);
        budget.check();
        checkCancellation(cancelled);
        post(Net.open(endpoint.toExternalForm()),payload,budget,cancelled);
    }
    static void post(HttpsURLConnection c, byte[] payload, Net.Budget budget) throws IOException {
        post(c,payload,budget,() -> false);
    }
    static void post(HttpsURLConnection c, byte[] payload, Net.Budget budget, BooleanSupplier cancelled) throws IOException {
        try {
            checkCancellation(cancelled);
            if (!valid(payload)) throw new IOException("Invalid report payload");
            budget.configure(c,3000,4000);
            c.setInstanceFollowRedirects(false);
            c.setUseCaches(false);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type","application/json");
            c.setRequestProperty("Cache-Control","no-store");
            c.setFixedLengthStreamingMode(payload.length);
            checkCancellation(cancelled);
            try (OutputStream out=c.getOutputStream()) {
                budget.check(); checkCancellation(cancelled); out.write(payload);
            }
            checkCancellation(cancelled);
            budget.check();
            c.setReadTimeout(budget.timeout(4000));
            // Contract: 204 only. Never read or log a server-controlled response body.
            checkCancellation(cancelled);
            if (c.getResponseCode()!=204) throw new IOException("Report receipt rejected");
            budget.check(); checkCancellation(cancelled);
        } finally { c.disconnect(); }
    }
}
