package fr.bloquepub.app;

import java.io.*;
import java.net.*;
import java.security.*;
import javax.net.ssl.HttpsURLConnection;

/** Experimental transport. Endpoint must come from local trusted configuration, never a feed. */
final class SecurityFeedTransport {
    private SecurityFeedTransport() {}

    static byte[] download(String configuredEndpoint, String requestedEndpoint,
                           SecurityFeedManifest manifest) throws IOException {
        URL endpoint = authorized(configuredEndpoint, requestedEndpoint);
        if (manifest == null) throw new IOException("Missing verified manifest");
        Net.Budget budget = new Net.Budget(30_000);
        budget.check();
        return receive(Net.open(endpoint.toExternalForm()), manifest, budget);
    }

    /** Fetch untrusted envelope from a separately approved fixed HTTPS URL. */
    static byte[] downloadManifest(SecurityFeedManifest.Family family, String configuredEndpoint, String requestedEndpoint) throws IOException {
        if (family == null) throw new IOException("Missing locally configured feed family");
        URL endpoint = authorized(configuredEndpoint, requestedEndpoint);
        Net.Budget budget = new Net.Budget(10_000);
        budget.check();
        return receiveManifest(family, Net.open(endpoint.toExternalForm()), budget);
    }

    /** Fetch an untrusted root-signed mandate; the local trust authenticates it. */
    static byte[] downloadMandate(String configuredEndpoint, String requestedEndpoint) throws IOException {
        URL endpoint = authorized(configuredEndpoint, requestedEndpoint);
        Net.Budget budget = new Net.Budget(10_000);
        budget.check();
        return receiveEnvelope(Net.open(endpoint.toExternalForm()), budget, DelegatedFeedTrust.MAX_MANDATE_BYTES);
    }

    static byte[] receiveManifest(SecurityFeedManifest.Family family, HttpsURLConnection connection, Net.Budget budget) throws IOException {
        if (family == null) { connection.disconnect(); throw new IOException("Missing locally configured feed family"); }
        byte[] envelope = receiveEnvelope(connection, budget, SecurityManifestWire.MAX_BYTES);
        SecurityManifestWire.decode(family, envelope); // local family, structural validation only; authenticate separately
        return envelope;
    }

    private static byte[] receiveEnvelope(HttpsURLConnection connection, Net.Budget budget, int limit) throws IOException {
        try {
            budget.configure(connection, 5000, 7000);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setRequestMethod("GET");
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("Cache-Control", "no-cache, no-store");
            if (connection.getResponseCode() != 200) throw new IOException("Security manifest HTTP status rejected");
            budget.check();
            if (!Net.freshAge(connection.getHeaderField("Age"))) throw new IOException("Cached security manifest rejected");
            byte[] envelope = Net.read(Net.body(connection, budget, limit), limit);
            budget.check();
            return envelope;
        } finally { connection.disconnect(); }
    }

    static URL authorized(String configured, String requested) throws IOException {
        if (configured == null || !configured.equals(requested))
            throw new IOException("Unauthorized security endpoint");
        try {
            URI uri = new URI(configured);
            URL url = uri.toURL();
            if (!Net.secureEndpoint(url) || uri.getHost() == null || uri.getRawQuery() != null ||
                    uri.getRawPath() == null || uri.getRawPath().isEmpty() ||
                    !uri.normalize().equals(uri)) throw new IOException("Invalid security endpoint");
            return url;
        } catch (URISyntaxException | IllegalArgumentException e) {
            throw new IOException("Invalid security endpoint", e);
        }
    }

    // Package-private seam for synthetic HTTP tests; production uses download only.
    static byte[] receive(HttpsURLConnection connection, SecurityFeedManifest manifest,
                          Net.Budget budget) throws IOException {
        try {
            if (manifest == null) throw new IOException("Missing verified manifest");
            budget.configure(connection, 5000, 7000);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setRequestMethod("GET");
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("Cache-Control", "no-cache, no-store");
            if (connection.getResponseCode() != 200) throw new IOException("Security feed HTTP status rejected");
            budget.check();
            if (!Net.freshAge(connection.getHeaderField("Age"))) throw new IOException("Cached security feed rejected");
            String length = connection.getHeaderField("Content-Length");
            if (length != null && !length.equals(Integer.toString(manifest.length())))
                throw new IOException("Security feed HTTP length mismatch");
            // The authenticated manifest supplies the exact size even for chunked HTTP.
            // Read into one final array; retain length/EOF, budget and digest checks.
            byte[] body = Net.readKnownBody(Net.body(connection, budget, manifest.length()),
                    manifest.length(), SecurityDomainFeed.MAX_BYTES);
            budget.check();
            if (body.length != manifest.length()) throw new IOException("Security feed length mismatch");
            try {
                if (!MessageDigest.isEqual(manifest.digest(), MessageDigest.getInstance("SHA-256").digest(body)))
                    throw new IOException("Security feed digest mismatch");
            } catch (NoSuchAlgorithmException e) { throw new IOException("SHA-256 unavailable", e); }
            budget.check();
            return body;
        } finally { connection.disconnect(); }
    }
}
