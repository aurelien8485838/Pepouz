package fr.pepouz.app;

import java.io.*;
import java.nio.file.*;
import java.nio.channels.*;
import java.security.PublicKey;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.function.LongSupplier;

/** Experimental orchestration. Disk is authoritative; no VPN publication here. */
final class SecurityFeedCoordinator {
    interface Download { byte[] fetch(String endpoint, SecurityFeedManifest manifest) throws IOException; }
    /** Untrusted mandate bytes from a locally configured route. */
    interface MandateSource { byte[] fetch() throws IOException; }
    private final String source, endpoint;
    private final Trust trust;
    private final SecurityFeedManifest.Family family;
    private final PublicKey key;
    private final SecurityFeedStore store;
    private final DelegatedFeedTrust delegation;
    private final Path operationLock;
    private final LongSupplier clock;
    private final Download download;
    private final Set<String> base, exceptions;
    private ListLimits limits;
    /** Set once at start, from the application itself. */
    synchronized void limit(ListLimits value)throws IOException {
        if(limits!=null||value==null)throw new IOException("Invalid list limits");
        limits=value;
    }

    /** Local trust configuration, not metadata supplied by the feed. */
    static final class Trust {
        final String source, endpoint;
        final SecurityFeedManifest.Family family;
        private final java.math.BigInteger modulus, exponent;
        Trust(String source, String endpoint, PublicKey key) throws IOException {
            this(source,endpoint,key,SecurityFeedManifest.Family.SECURITY);
        }
        Trust(String source,String endpoint,PublicKey key,SecurityFeedManifest.Family family)throws IOException {
            this.family=Objects.requireNonNull(family);
            SecurityFeedTransport.authorized(endpoint, endpoint);
            if (source == null || !source.matches("[a-z0-9][a-z0-9-]{0,63}") ||
                    !(key instanceof java.security.interfaces.RSAPublicKey))
                throw new IOException("Invalid security trust configuration");
            java.security.interfaces.RSAPublicKey rsa = (java.security.interfaces.RSAPublicKey) key;
            this.modulus = rsa.getModulus(); this.exponent = rsa.getPublicExponent();
            if (modulus.bitLength() < 2048 || modulus.bitLength() > 4096 || exponent.signum() <= 0)
                throw new IOException("Invalid security trust key");
            this.source = source; this.endpoint = endpoint;
        }
        boolean matches(Trust other) {
            return other != null && family==other.family && source.equals(other.source) && endpoint.equals(other.endpoint)
                    && modulus.equals(other.modulus) && exponent.equals(other.exponent);
        }
    }

    SecurityFeedCoordinator(Path directory, String source, String endpoint, PublicKey key,
                            Set<String> base, Set<String> exceptions, LongSupplier clock) throws IOException {
        this(directory, source, endpoint, key, base, exceptions, clock,
                (url, manifest) -> SecurityFeedTransport.download(url, url, manifest));
    }

    /** Transport-backed acquisition; callers must supply locally approved trust and family. */
    SecurityFeedCoordinator(Path directory,String source,String endpoint,PublicKey key,
                            Set<String> base,Set<String> exceptions,LongSupplier clock,
                            SecurityFeedManifest.Family family)throws IOException {
        this(directory,source,endpoint,key,base,exceptions,clock,
                (url,manifest)->SecurityFeedTransport.download(url,url,manifest),family);
    }

    // Test seam; transport-backed constructors above are intended for future production wiring.
    SecurityFeedCoordinator(Path directory, String source, String endpoint, PublicKey key,
                            Set<String> base, Set<String> exceptions, LongSupplier clock, Download download) throws IOException {
        this(directory,source,endpoint,key,base,exceptions,clock,download,SecurityFeedManifest.Family.SECURITY);
    }

    /** Explicit family; advertising acquisition is staging only, never a security publication. */
    SecurityFeedCoordinator(Path directory,String source,String endpoint,PublicKey key,
                            Set<String> base,Set<String> exceptions,LongSupplier clock,Download download,
                            SecurityFeedManifest.Family family)throws IOException {
        this(directory,source,endpoint,key,base,exceptions,clock,download,family,null);
    }

    /** Locally authenticated delegation only; not a remote trust configuration. */
    SecurityFeedCoordinator(Path directory,DelegatedFeedTrust delegation,String endpoint,
                            Set<String> base,Set<String> exceptions,LongSupplier clock,Download download)throws IOException {
        this(directory,delegation.source(),endpoint,delegation.key(),base,exceptions,clock,download,delegation.family(),delegation);
    }

    private SecurityFeedCoordinator(Path directory,String source,String endpoint,PublicKey key,
                            Set<String> base,Set<String> exceptions,LongSupplier clock,Download download,
                            SecurityFeedManifest.Family family,DelegatedFeedTrust delegation)throws IOException {
        this.delegation=delegation;
        this.family=Objects.requireNonNull(family);
        this.trust = new Trust(source, endpoint, key,family);
        this.source = source; this.endpoint = endpoint; this.key = key;
        this.clock = Objects.requireNonNull(clock); this.download = Objects.requireNonNull(download);
        this.base = Collections.unmodifiableSet(new HashSet<>(base));
        this.exceptions = Collections.unmodifiableSet(new HashSet<>(exceptions));
        this.store = delegation==null?new SecurityFeedStore(directory,source,key,family):new SecurityFeedStore(directory,delegation);
        this.operationLock = directory.toRealPath().resolve(family==SecurityFeedManifest.Family.SECURITY?"security-refresh.lock":"advertising-refresh.lock");
    }

    /** On any error, do not publish; recover explicitly from the authenticated disk record. */
    synchronized void update(String declaredSource, long sequence, long expires, int length,
                             byte[] digest, byte[] signature) throws IOException {
        RuleParser.checkInterrupted();
        try (FileChannel channel = openOperationLock(); FileLock lock = SecurityFeedStore.acquire(channel)) {
            updateLocked(declaredSource, sequence, expires, length, digest, signature, null, null);
        }
    }

    private FileChannel openOperationLock() throws IOException {
        return FileChannel.open(operationLock, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
    }

    private void requireScope(SecurityFeedManifest manifest,long now)throws IOException {
        requireScope(manifest,now,delegation);
    }
    private void requireScope(SecurityFeedManifest manifest,long now,DelegatedFeedTrust trust)throws IOException {
        SecurityFeedManifest.requireFresh(family,manifest.expires(),now);
        if(trust!=null)trust.requireScope(manifest,now);
    }

    private void updateLocked(String declaredSource, long sequence, long expires, int length,
                              byte[] digest, byte[] signature, SecurityRulePublication.Inputs inputs, DelegatedFeedTrust successor) throws IOException {
        updateLocked(declaredSource,sequence,expires,length,digest,signature,inputs,successor,endpoint);
    }
    private void updateLocked(String declaredSource, long sequence, long expires, int length,
                              byte[] digest, byte[] signature, SecurityRulePublication.Inputs inputs, DelegatedFeedTrust successor, String route) throws IOException {
        RuleParser.checkInterrupted();
        byte[] hash = digest == null ? null : digest.clone();
        byte[] sig = signature == null ? null : signature.clone();
        long now = clock.getAsLong();
        SecurityFeedManifest.requireFresh(family,expires, now);
        SecurityFeedManifest m = SecurityFeedManifest.verify(family,source, key, store.floor(), now,
                declaredSource, sequence, expires, length, hash, sig);
        // Authentication and rollback-floor parsing can take time; recheck before opening the connection.
        DelegatedFeedTrust covering=successor!=null?successor:store.trust();
        requireScope(m,clock.getAsLong(),covering);
        // The root did not read this list: without the limits of the phone it is not admissible at all.
        boolean unread=covering!=null&&covering.open();
        if(unread&&limits==null)throw new IOException("Open mandate without limits");
        RuleParser.checkInterrupted();
        byte[] body = download.fetch(route, m);
        if (body == null || body.length != length) throw new IOException("Invalid security download length");
        body = body.clone();
        try {
            if (!MessageDigest.isEqual(m.digest(), MessageDigest.getInstance("SHA-256").digest(body)))
                throw new IOException("Invalid security download digest");
        } catch (NoSuchAlgorithmException e) { throw new IOException(e); }
        // Bound both independent layers before committing; the store revalidates signature/body.
        if(family==SecurityFeedManifest.Family.ADVERTISING) {
            // Signed advertising rules replace the previous downloaded corpus, not the security layer.
            // Final merged capacity is checked by the runtime before any future publication.
            ScopedAdvertisingFeed.Parsed parsed=ScopedAdvertisingFeed.signed(body);
            SecurityDomainFeed.validateCapacity(parsed.suffix,exceptions,Collections.emptySet(),Collections.emptySet(),parsed.exact.size());
            if(unread){
                SecurityFeedStore.Last last=store.last();
                limits.checkAds(last==null?null:last.exact,last==null?null:last.domains,parsed.exact,parsed.suffix,last==null?0:clock.getAsLong()-last.written);
            }
        } else {
            Set<String> names=SecurityDomainFeed.read(new ByteArrayInputStream(body));
            SecurityDomainFeed.validateCapacity(inputs == null ? base : inputs.originalDeny, inputs == null ? exceptions : inputs.allow,
                names,inputs == null ? Collections.emptySet() : inputs.securityAllow,inputs==null?0:inputs.originalExactCount());
            if(limits!=null){
                SecurityFeedStore.Last last=store.last();
                limits.check(last==null?null:last.domains,names,last==null?0:clock.getAsLong()-last.written);
            }
        }
        RuleParser.checkInterrupted();
        store.commit(clock.getAsLong(), sequence, expires, hash, sig, body, successor);
    }

    /** Update and publish against the installed baseline under one operation lock. */
    synchronized void updateCurrent(SecurityRulePublication gate, SecurityRulePublication.Inputs inputs,
                                    String declaredSource,long sequence,long expires,int length,
                                    byte[] digest,byte[] signature)throws IOException {
        gate.requireTrust(trust);
        RuleParser.checkInterrupted();
        try(FileChannel channel=openOperationLock();FileLock lock=SecurityFeedStore.acquire(channel)) {
            gate.requireInstalled(inputs);
            updateLocked(declaredSource,sequence,expires,length,digest,signature,inputs,null);
            gate.publish(inputs,recoverCandidate(inputs),clock);
        }
    }

    enum RenewalResult { UPDATED, UNCHANGED, RECOVERED }

    /** Periodic checks may legitimately receive the identical signed declaration.
     * Accept equality only against the authenticated disk record and the pinned key.
     * Explicit update/commit remains strictly increasing; no expiry extension at equal sequence. */
    synchronized RenewalResult renewCurrent(SecurityRulePublication gate, SecurityRulePublication.Inputs inputs,
                                            SecurityManifestWire.Declaration declaration)throws IOException {
        gate.requireTrust(trust);
        RuleParser.checkInterrupted();
        if(declaration.family!=SecurityFeedManifest.Family.SECURITY)throw new IOException("Wrong renewal family");
        try(FileChannel channel=openOperationLock();FileLock lock=SecurityFeedStore.acquire(channel)) {
            gate.requireInstalled(inputs);
            long now=clock.getAsLong();
            SecurityFeedManifest.requireFresh(family,declaration.expires,now);
            SecurityFeedManifest previous=store.authenticatedManifest();
            long floor=previous==null?0:previous.sequence();
            if(floor>0&&declaration.sequence==floor){
                // Authenticate even an unchanged declaration. A matching sequence alone is not trust.
                SecurityFeedManifest same=SecurityFeedManifest.verify(source,key,floor-1,now,
                        declaration.source,declaration.sequence,declaration.expires,declaration.length,
                        declaration.digest(),declaration.signature());
                requireScope(same,clock.getAsLong());
                if(!previous.sameRecord(same))throw new IOException("Conflicting security declaration at same sequence");
                RuleParser.checkInterrupted();
                if(gate.alreadyApplied(inputs,same,clock))return RenewalResult.UNCHANGED;
                // The record may have been committed before an interrupted publication. Recover
                // without downloading or rewriting the body. The generation gate rechecks freshness.
                Candidate candidate=recoverCandidate(inputs);
                if(!same.sameRecord(candidate.manifest))throw new IOException("Security record changed during renewal");
                gate.publish(inputs,candidate,clock);
                return RenewalResult.RECOVERED;
            }
            // Older sequences and invalid signatures are still rejected by the strict path.
            updateLocked(declaration.source,declaration.sequence,declaration.expires,declaration.length,
                    declaration.digest(),declaration.signature(),inputs,null);
            gate.publish(inputs,recoverCandidate(inputs),clock);
            return RenewalResult.UPDATED;
        }
    }

    /** Stage a signed advertising record without exposing it to the active index.
     * Equality is accepted only with the same authenticated fresh declaration. */
    synchronized RenewalResult renewAdvertising(SecurityManifestWire.Declaration declaration)throws IOException {
        return renewAdvertising(declaration,null);
    }
    /** The mandate route is consulted only when the current mandate cannot authorize the
     * announced feed. Any refusal leaves the stored feed, floor and mandate untouched. */
    synchronized RenewalResult renewAdvertising(SecurityManifestWire.Declaration declaration,MandateSource mandates)throws IOException {
        return renewAdvertising(declaration,mandates,endpoint);
    }
    /** True once this phone holds a list of the automatic route: the former route is then behind it for ever. */
    synchronized boolean automatic()throws IOException {
        DelegatedFeedTrust trust=store.trust();return trust!=null&&trust.open();
    }
    synchronized RenewalResult renewAdvertising(SecurityManifestWire.Declaration declaration,MandateSource mandates,String route)throws IOException {
        if(family!=SecurityFeedManifest.Family.ADVERTISING||declaration.family!=family)
            throw new IOException("Wrong advertising renewal family");
        RuleParser.checkInterrupted();
        try(FileChannel channel=openOperationLock();FileLock lock=SecurityFeedStore.acquire(channel)) {
            long now=clock.getAsLong();
            SecurityFeedManifest previous=store.authenticatedManifest();
            long floor=previous==null?0:previous.sequence();
            if(floor>0&&declaration.sequence==floor){
                SecurityFeedManifest same=SecurityFeedManifest.verify(family,source,key,floor-1,now,
                        declaration.source,declaration.sequence,declaration.expires,declaration.length,
                        declaration.digest(),declaration.signature());
                if(!previous.sameRecord(same))throw new IOException("Conflicting advertising declaration");
                requireScope(same,clock.getAsLong(),store.trust());
                RuleParser.checkInterrupted();
                return RenewalResult.UNCHANGED;
            }
            DelegatedFeedTrust successor=null;
            if(mandates!=null&&delegation!=null&&delegation.scoped()&&declaration.sequence>floor){
                DelegatedFeedTrust trust=store.trust();
                if(!trust.admits(declaration,clock.getAsLong())){
                    successor=delegation.decodeMandate(mandates.fetch());
                    RuleParser.checkInterrupted();
                    successor.requireSuccessorOf(trust);
                    successor.verifyFeed(declaration,floor,clock.getAsLong());
                }
            }
            updateLocked(declaration.source,declaration.sequence,declaration.expires,declaration.length,
                    declaration.digest(),declaration.signature(),null,successor,route);
            return RenewalResult.UPDATED;
        }
    }

    /** Fresh immutable authenticated advertising input, not a proof of publication. */
    synchronized SecurityFeedStore.Snapshot advertisingSnapshot()throws IOException {
        if(family!=SecurityFeedManifest.Family.ADVERTISING)throw new IOException("Wrong advertising snapshot family");
        RuleParser.checkInterrupted();
        try(FileChannel channel=openOperationLock();FileLock lock=SecurityFeedStore.acquire(channel)) {
            SecurityFeedStore.Snapshot snapshot=store.snapshot(clock.getAsLong());
            requireScope(snapshot.manifest,clock.getAsLong(),snapshot.trust);
            RuleParser.checkInterrupted();
            return snapshot;
        }
    }

    /** Bound provenance, created only from the authenticated store under the operation lock. */
    static final class AdvertisingRecord {
        final Trust trust;
        final SecurityFeedManifest manifest;
        final Set<String> domains,exact;
        private AdvertisingRecord(Trust trust,SecurityFeedStore.Snapshot snapshot){
            this.trust=trust;this.manifest=snapshot.manifest;this.domains=snapshot.domains;this.exact=snapshot.exact;
        }
    }
    interface AdvertisingPublisher { void publish(AdvertisingRecord record)throws IOException; }
    /** Hold the family operation lock through publication. A missing/invalid record may be
     * represented by null only for an explicitly permitted unavailable baseline. Never
     * catch publication failures or retry the callback. */
    synchronized void useAdvertisingRecord(boolean allowUnavailable,AdvertisingPublisher publisher)throws IOException {
        if(family!=SecurityFeedManifest.Family.ADVERTISING)throw new IOException("Wrong advertising publication family");
        Objects.requireNonNull(publisher);RuleParser.checkInterrupted();
        try(FileChannel channel=openOperationLock();FileLock lock=SecurityFeedStore.acquire(channel)) {
            AdvertisingRecord record;
            try {
                SecurityFeedStore.Snapshot snapshot=store.snapshot(clock.getAsLong());
                requireScope(snapshot.manifest,clock.getAsLong(),snapshot.trust);
                record=new AdvertisingRecord(trust,snapshot);
            }catch(IOException unavailable){
                if(!allowUnavailable||unavailable instanceof InterruptedIOException||Thread.currentThread().isInterrupted())throw unavailable;
                record=null;
            }
            RuleParser.checkInterrupted();
            publisher.publish(record);
        }
    }

    /** A candidate and its provenance come from the same authenticated record. */
    static final class Candidate {
        final FilterIndex index;
        final SecurityFeedManifest manifest;
        final SecurityRulePublication.Inputs inputs;
        final Trust trust;
        private Candidate(FilterIndex index, SecurityFeedManifest manifest, SecurityRulePublication.Inputs inputs, Trust trust) {
            this.index = index; this.manifest = manifest; this.inputs = inputs; this.trust = trust;
        }
    }

    /** Rebuild from disk after success or ambiguous failure; never silently fall back to stale data. */
    synchronized Candidate recoverCandidate() throws IOException {
        return recoverCandidate(null);
    }

    private Candidate recoverCandidate(SecurityRulePublication.Inputs inputs) throws IOException {
        RuleParser.checkInterrupted();
        if(family!=SecurityFeedManifest.Family.SECURITY)throw new IOException("Advertising record is not a security candidate");
        SecurityFeedStore.Snapshot snapshot = store.snapshot(clock.getAsLong());
        FilterIndex result = inputs==null?SecurityDomainFeed.candidate(base,exceptions,snapshot.domains):inputs.protectedIndex(snapshot.domains);
        RuleParser.checkInterrupted();
        long currentSequence = store.floor();
        long now = clock.getAsLong();
        requireScope(snapshot.manifest,now);
        if (currentSequence != snapshot.manifest.sequence())
            throw new IOException("Security candidate expired or superseded");
        RuleParser.checkInterrupted();
        return new Candidate(result, snapshot.manifest, inputs, trust);
    }

    /** Publication contract for cooperating coordinators. Callback must be short, atomic,
     * non-reentrant and must not perform I/O. Caller owns rules/cache synchronization.
     * All production writers must use this coordinator; direct store commits are not covered. */
    interface Publisher { void publish(Candidate candidate) throws IOException; }
    synchronized void publishCurrent(Publisher publisher) throws IOException {
        Objects.requireNonNull(publisher);
        RuleParser.checkInterrupted();
        try (FileChannel channel = openOperationLock(); FileLock lock = SecurityFeedStore.acquire(channel)) {
            Candidate candidate = recoverCandidate();
            RuleParser.checkInterrupted();
            long now = clock.getAsLong();
            requireScope(candidate.manifest,now);
            publisher.publish(candidate);
        }
    }

    /** Generation-bound publication: build from the exact inputs of the installed baseline,
     * not the possibly stale sets captured when this coordinator was created. */
    synchronized void publishCurrent(SecurityRulePublication gate, SecurityRulePublication.Inputs inputs) throws IOException {
        Objects.requireNonNull(gate); Objects.requireNonNull(inputs);
        gate.requireTrust(trust);
        RuleParser.checkInterrupted();
        try (FileChannel channel = openOperationLock(); FileLock lock = SecurityFeedStore.acquire(channel)) {
            Candidate candidate = recoverCandidate(inputs);
            gate.publish(inputs, candidate, clock);
        }
    }

    /** Replace a baseline and its protection together, under the operation lock. */
    synchronized void installProtectedBase(SecurityRulePublication gate, SecurityRulePublication.Inputs inputs) throws IOException {
        Objects.requireNonNull(gate); Objects.requireNonNull(inputs);
        gate.requireTrust(trust);
        RuleParser.checkInterrupted();
        try (FileChannel channel = openOperationLock(); FileLock lock = SecurityFeedStore.acquire(channel)) {
            Candidate candidate = recoverCandidate(inputs);
            gate.installProtectedBase(inputs, candidate, clock);
        }
    }

    /** Runtime baseline replacement: prepare under the security operation lock, then persist the
     * ordinary filters, then recheck freshness and publish. The persistence callback is invoked
     * at most once. Failure after persistence is reported, not silently published or retried. */
    synchronized void installProtectedBase(SecurityRulePublication gate, SecurityRulePublication.Inputs inputs,
                                           RuleRuntime.Persist persist) throws IOException {
        Objects.requireNonNull(gate);Objects.requireNonNull(inputs);Objects.requireNonNull(persist);
        gate.requireTrust(trust);RuleParser.checkInterrupted();
        try (FileChannel channel=openOperationLock();FileLock lock=SecurityFeedStore.acquire(channel)) {
            Candidate candidate=recoverCandidate(inputs);
            gate.validateProtectedBase(inputs,candidate,clock);
            RuleParser.checkInterrupted();
            persist.commit();
            gate.installProtectedBase(inputs,candidate,clock);
        }
    }

    // Existing host tests use this convenience method; future VPN publication must use provenance.
    synchronized FilterIndex recover() throws IOException {
        return recoverCandidate().index;
    }
}
