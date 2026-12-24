package fr.pepouz.app;

import java.io.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** In-memory staging only. Caller must independently authorize the source and manifest. */
final class SecurityFeedRefresh {
    private final Set<String> base, exceptions;
    private final AtomicBoolean busy = new AtomicBoolean();
    private volatile FilterIndex active;

    SecurityFeedRefresh(Set<String> base, Set<String> exceptions) throws IOException {
        this.base = Collections.unmodifiableSet(new HashSet<>(base));
        this.exceptions = Collections.unmodifiableSet(new HashSet<>(exceptions));
        active = SecurityDomainFeed.candidate(this.base, this.exceptions, Collections.emptySet());
    }

    FilterIndex active() { return active; }

    /** Takes ownership of input, including on rejection. No persistence or network access. */
    void refresh(InputStream input, int expectedBytes, byte[] expectedSha256) throws IOException {
        FilterIndex candidate;
        boolean acquired = false;
        try {
            try (InputStream owned = Objects.requireNonNull(input)) {
                if (!busy.compareAndSet(false, true)) throw new IOException("Security refresh busy");
                acquired = true;
                if (expectedBytes <= 0 || expectedBytes > SecurityDomainFeed.MAX_BYTES ||
                        expectedSha256 == null || expectedSha256.length != 32)
                    throw new IOException("Invalid security manifest");
                byte[] expected = expectedSha256.clone();
                MessageDigest digest;
                try { digest = MessageDigest.getInstance("SHA-256"); }
                catch (NoSuchAlgorithmException e) { throw new IOException("SHA-256 unavailable", e); }
                byte[] body = new byte[expectedBytes];
                int pos = 0;
                while (pos < body.length) {
                    RuleParser.checkInterrupted();
                    int n = owned.read(body, pos, body.length - pos);
                    if (n <= 0) throw new IOException("Incomplete security feed");
                    pos += n;
                }
                RuleParser.checkInterrupted();
                if (owned.read() != -1) throw new IOException("Unexpected security feed length");
                if (!MessageDigest.isEqual(expected, digest.digest(body)))
                    throw new IOException("Security feed digest mismatch");
                Set<String> domains = SecurityDomainFeed.read(new ByteArrayInputStream(body));
                candidate = SecurityDomainFeed.candidate(base, exceptions, domains);
            }
            // Publish only after stream close succeeds and the candidate is complete.
            RuleParser.checkInterrupted();
            active = candidate;
        } finally {
            if (acquired) busy.set(false);
        }
    }
}
