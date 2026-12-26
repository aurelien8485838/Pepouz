package fr.pepouz.app;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.*;
import java.security.*;
import java.util.Set;

/** Experimental single-source store. Exclusive writer per private directory; no VPN activation. */
final class SecurityFeedStore {
    private static final int SECURITY_MAGIC = 0x50534631, ADVERTISING_MAGIC = 0x50414631;
    private static final int DELEGATED_SECURITY_MAGIC = 0x50534632, DELEGATED_ADVERTISING_MAGIC = 0x50414632;
    // Self-describing scoped record: the signed mandate and its feed are replaced together.
    private static final int MANDATED_ADVERTISING_MAGIC = 0x50414633;
    private final Path directory, state;
    private final SecurityFeedManifest.Family family;
    private final int magic;
    private final String prefix;
    private final String source;
    private final PublicKey key;
    private final DelegatedFeedTrust delegation;
    interface CommitProbe { void checkpoint(boolean renamed) throws IOException; }
    private final CommitProbe probe;

    SecurityFeedStore(Path directory, String source, PublicKey key) throws IOException {
        this(directory, source, key, SecurityFeedManifest.Family.SECURITY, renamed -> {});
    }
    /** Independent family, file, lock, staging namespace and cryptographic header. */
    SecurityFeedStore(Path directory,String source,PublicKey key,SecurityFeedManifest.Family family)throws IOException {
        this(directory,source,key,family,renamed -> {});
    }

    // Host fault-injection seam; production constructor uses a no-op probe.
    SecurityFeedStore(Path directory, String source, PublicKey key, CommitProbe probe) throws IOException {
        this(directory,source,key,SecurityFeedManifest.Family.SECURITY,probe);
    }
    private SecurityFeedStore(Path directory,String source,PublicKey key,SecurityFeedManifest.Family family,CommitProbe probe)throws IOException {
        this(directory,source,key,family,probe,null);
    }

    /** Explicit qualification-only delegated store; no change to legacy callers. */
    SecurityFeedStore(Path directory,DelegatedFeedTrust delegation)throws IOException{
        this(directory,delegation.source(),delegation.key(),delegation.family(),renamed->{},delegation);
    }

    private SecurityFeedStore(Path directory,String source,PublicKey key,SecurityFeedManifest.Family family,CommitProbe probe,DelegatedFeedTrust delegation)throws IOException{
        this.delegation=delegation;
        this.probe = java.util.Objects.requireNonNull(probe);
        this.family=java.util.Objects.requireNonNull(family);
        this.prefix=family==SecurityFeedManifest.Family.SECURITY?"security":"advertising";
        this.magic=family==SecurityFeedManifest.Family.SECURITY
                ?(delegation==null?SECURITY_MAGIC:DELEGATED_SECURITY_MAGIC)
                :(delegation==null?ADVERTISING_MAGIC:DELEGATED_ADVERTISING_MAGIC);
        this.directory = directory.toRealPath();
        if (!Files.isDirectory(this.directory)) throw new IOException("Invalid security directory");
        this.state = this.directory.resolve(prefix+"-feed.bin");
        this.source = source;
        this.key = key;
    }

    private static final class Record {
        final SecurityFeedManifest manifest;
        final Set<String> domains, exact;
        final DelegatedFeedTrust trust;
        Record(SecurityFeedManifest manifest, Set<String> domains, Set<String> exact, DelegatedFeedTrust trust) { this.manifest = manifest; this.domains = domains; this.exact=exact; this.trust=trust; }
    }

    /** Read even an expired authenticated record to retain its rollback floor. */
    private Record read() throws IOException {
        InputStream raw;
        try { raw = Files.newInputStream(state, LinkOption.NOFOLLOW_LINKS); }
        catch (NoSuchFileException e) { return null; }
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(raw))) {
            int header=in.readInt();
            DelegatedFeedTrust trust=delegation;
            if(delegation!=null&&delegation.scoped()&&header==MANDATED_ADVERTISING_MAGIC){
                int size=in.readUnsignedShort();
                if(size==0||size>DelegatedFeedTrust.MAX_MANDATE_BYTES)throw new IOException("Invalid stored mandate size");
                byte[] mandate=new byte[size];in.readFully(mandate);
                trust=delegation.decodeMandate(mandate);
            }else if (header != magic) throw new IOException("Invalid security store format");
            else if(delegation!=null){
                byte[] identity=new byte[32];in.readFully(identity);
                if(!MessageDigest.isEqual(identity,delegation.checkpointIdentity()))
                    throw new IOException("Stored delegation checkpoint mismatch");
            }
            long sequence = in.readLong(), expires = in.readLong();
            int length = in.readInt();
            byte[] digest = new byte[32]; in.readFully(digest);
            int sigLength = in.readUnsignedShort();
            if (sigLength == 0 || sigLength > 512) throw new IOException("Invalid stored signature length");
            byte[] signature = new byte[sigLength]; in.readFully(signature);
            SecurityFeedManifest m = SecurityFeedManifest.verify(family, source, key, 0, 0, source,
                    sequence, expires, length, digest, signature);
            if(trust!=null)trust.requireRecordScope(m);
            byte[] body = new byte[m.length()]; in.readFully(body);
            if (in.read() != -1) throw new IOException("Trailing security store data");
            // Reuse the parsed, immutable set; do not retain the body or parse it twice.
            return validateBody(m, body, trust);
        }
    }

    private static Record validateBody(SecurityFeedManifest m, byte[] body, DelegatedFeedTrust trust) throws IOException {
        try {
            if (body.length != m.length() || !MessageDigest.isEqual(m.digest(), MessageDigest.getInstance("SHA-256").digest(body)))
                throw new IOException("Invalid stored security feed");
        } catch (NoSuchAlgorithmException e) { throw new IOException(e); }
        if(m.family()==SecurityFeedManifest.Family.ADVERTISING){
            ScopedAdvertisingFeed.Parsed parsed=ScopedAdvertisingFeed.signed(body);
            return new Record(m,parsed.suffix,parsed.exact,trust);
        }
        return new Record(m,SecurityDomainFeed.read(new ByteArrayInputStream(body)),java.util.Collections.emptySet(),trust);
    }

    synchronized long floor() throws IOException {
        Record previous = read();
        return previous == null ? 0 : previous.manifest.sequence();
    }

    /** Latest mandate known locally: the build mandate, or a later one kept with its feed. */
    synchronized DelegatedFeedTrust trust()throws IOException{return trust(read());}
    private DelegatedFeedTrust trust(Record record){
        return record==null||delegation==null||delegation.newerThan(record.trust)?delegation:record.trust;
    }

    static final class Snapshot {
        final DelegatedFeedTrust trust;
        final SecurityFeedManifest manifest;
        final Set<String> domains, exact;
        private Snapshot(SecurityFeedManifest manifest, Set<String> domains, Set<String> exact, DelegatedFeedTrust trust) {
            this.trust=trust;
            this.manifest = manifest; this.domains = domains; this.exact=exact;
        }
    }

    /** Authenticated record, even if expired; never a proof of current protection.
     * Only the coordinator may use this for comparing a renewal declaration. */
    synchronized SecurityFeedManifest authenticatedManifest() throws IOException {
        Record record = read();
        return record==null?null:record.manifest;
    }

    /** Names of the last authenticated list, even expired, and when this phone wrote them. Null without a list. */
    static final class Last {
        final Set<String> domains,exact;final long written;
        private Last(Set<String> domains,Set<String> exact,long written){this.domains=domains;this.exact=exact;this.written=written;}
    }
    synchronized Last last()throws IOException {
        Record record=read();
        return record==null?null:new Last(record.domains,record.exact,Files.getLastModifiedTime(state,LinkOption.NOFOLLOW_LINKS).toMillis());
    }

    static final class NoFreshFeed extends IOException {
        NoFreshFeed(){super("No fresh security feed");}
    }

    synchronized Snapshot snapshot(long now) throws IOException {
        Record record = read();
        if (record == null) throw new NoFreshFeed();
        // A missing or genuinely expired authenticated record is distinct from corruption,
        // an invalid clock, excessive future validity, cancellation or storage failure.
        if (now >= 0 && record.manifest.expires() <= now) throw new NoFreshFeed();
        SecurityFeedManifest.requireFresh(family,record.manifest.expires(),now);
        if(record.trust!=null)record.trust.requireScope(record.manifest,now);
        return new Snapshot(record.manifest, record.domains, record.exact, record.trust);
    }

    synchronized Set<String> load(long now) throws IOException {
        Snapshot snapshot=snapshot(now);
        if(!snapshot.exact.isEmpty())throw new IOException("Scoped record requires scoped snapshot");
        return snapshot.domains;
    }

    synchronized void commit(long now, long sequence, long expires, byte[] digest, byte[] signature, byte[] body) throws IOException {
        commit(now,sequence,expires,digest,signature,body,null);
    }
    /** A null successor keeps the current trust. A successor is written with the feed
     * it authorizes in one atomic replacement, or not at all. */
    synchronized void commit(long now, long sequence, long expires, byte[] digest, byte[] signature, byte[] body,
                             DelegatedFeedTrust successor) throws IOException {
        try (FileChannel channel = FileChannel.open(directory.resolve(prefix+"-feed.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             FileLock lock = acquire(channel)) {
            Record previous=read();
            DelegatedFeedTrust trust=trust(previous);
            if(successor!=null){successor.requireSuccessorOf(trust);trust=successor;}
            commitLocked(now, sequence, expires, digest, signature, body, previous==null?0:previous.manifest.sequence(), trust);
        }
    }

    /** Offline migration only. Both keys must originate from local approved configuration.
     * Authenticate the old record to preserve its sequence, then accept only the new key.
     * No fallback to the old key for ordinary loading or updates. */
    synchronized void migrateFrom(PublicKey previousKey, long now, long sequence, long expires,
                                  byte[] digest, byte[] signature, byte[] body) throws IOException {
        if (delegation!=null)throw new IOException("Delegated rotation requires separate trust transition");
        if (!(previousKey instanceof java.security.interfaces.RSAPublicKey) ||
                !(key instanceof java.security.interfaces.RSAPublicKey) ||
                ((java.security.interfaces.RSAPublicKey)previousKey).getModulus().equals(
                        ((java.security.interfaces.RSAPublicKey)key).getModulus()))
            throw new IOException("Invalid rotation keys");
        RuleParser.checkInterrupted();
        try (FileChannel channel = FileChannel.open(directory.resolve(prefix+"-feed.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             FileLock lock = acquire(channel)) {
            SecurityFeedStore previous = new SecurityFeedStore(directory, source, previousKey,family);
            Record record = previous.read();
            if (record == null) throw new IOException("Missing previous authenticated record");
            commitLocked(now, sequence, expires, digest, signature, body, record.manifest.sequence(), null);
        }
    }

    /** One-way local migration, preserving the authenticated direct-key floor.
     * Caller supplies the old approved public key and V2-approved replacement.
     * No deletion, old-key fallback, or change of source/family. */
    synchronized void migrateDirectToScoped(PublicKey previousKey,long now,
            SecurityManifestWire.Declaration next,byte[] body)throws IOException{
        if(delegation==null||!delegation.scoped()||next==null)
            throw new IOException("Missing scoped migration configuration");
        RuleParser.checkInterrupted();
        try(FileChannel channel=FileChannel.open(directory.resolve(prefix+"-feed.lock"),
                StandardOpenOption.CREATE,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS);
             FileLock lock=acquire(channel)){
            SecurityFeedStore old=new SecurityFeedStore(directory,source,previousKey,family);
            Record record=old.read();
            if(record==null)throw new IOException("Missing previous authenticated direct record");
            long floor=record.manifest.sequence();
            delegation.requireDirectMigration(previousKey,floor);
            delegation.verifyFeed(next,floor,now);
            if(body==null||body.length!=next.length)throw new IOException("Invalid migration body length");
            commitLocked(now,next.sequence,next.expires,next.digest(),next.signature(),body,floor,delegation);
        }
    }

    /** Explicit checkpoint-approved key replacement. The prior record is used
     * only to authenticate the rollback floor, never as a fresh fallback. */
    synchronized void rotateDelegated(DelegatedFeedTrust previous,long now,
            SecurityManifestWire.Declaration next,byte[] body)throws IOException{
        if(delegation==null||previous==null||next==null)
            throw new IOException("Missing delegated rotation configuration");
        RuleParser.checkInterrupted();
        try(FileChannel channel=FileChannel.open(directory.resolve(prefix+"-feed.lock"),
                StandardOpenOption.CREATE,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS);
            FileLock lock=acquire(channel)){
            delegation.requireRotationFrom(previous,0,now);
            SecurityFeedStore old=new SecurityFeedStore(directory,previous);
            Record record=old.read();
            if(record==null)throw new IOException("Missing previous authenticated record");
            long floor=record.manifest.sequence();
            delegation.requireRotationFrom(previous,floor,now);
            delegation.verifyFeed(next,floor,now);
            if(body==null||body.length!=next.length)throw new IOException("Invalid rotation body length");
            commitLocked(now,next.sequence,next.expires,next.digest(),next.signature(),body,floor,delegation);
        }
    }

    /** Set aside a record that cannot be authenticated any more, so that a damaged file never ends the protection
     * for good. Returns false when the record is absent or sound: a sound record always keeps its rollback floor.
     * What replaces it must still be signed, fresh, and above the floor of the mandate built into the application. */
    synchronized boolean setAsideDamaged() throws IOException {
        RuleParser.checkInterrupted();
        try (FileChannel channel = FileChannel.open(directory.resolve(prefix+"-feed.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             FileLock lock = acquire(channel)) {
            try { read(); return false; }
            catch (InterruptedIOException cancelled) { throw cancelled; }
            catch (IOException damaged) { RuleParser.checkInterrupted(); }
            Files.move(state, directory.resolve(prefix+"-damaged.bin"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            return true;
        }
    }

    static FileLock acquire(FileChannel channel) throws IOException {
        try {
            FileLock lock = channel.tryLock();
            if (lock != null) return lock;
        } catch (OverlappingFileLockException e) { throw new IOException("Security store busy", e); }
        throw new IOException("Security store busy");
    }

    private void commitLocked(long now, long sequence, long expires, byte[] digest, byte[] signature, byte[] body, long rollbackFloor, DelegatedFeedTrust trust) throws IOException {
        if (body == null || body.length == 0 || body.length > SecurityDomainFeed.MAX_BYTES ||
                digest == null || digest.length != 32 || signature == null || signature.length == 0 || signature.length > 512)
            throw new IOException("Invalid security record");
        byte[] content = body.clone(), hash = digest.clone(), sig = signature.clone();
        SecurityFeedManifest.requireFresh(family,expires,now);
        SecurityFeedManifest m = SecurityFeedManifest.verify(family, source, key, rollbackFloor, now, source,
                sequence, expires, content.length, hash, sig);
        if(trust!=null)trust.requireScope(m,now);
        validateBody(m, content, trust);
        byte[] mandate=trust!=null&&trust.scoped()?trust.mandate():null;
        RuleParser.checkInterrupted();
        // All cooperating writers hold the same persistent lock file. Never unlink it.
        try (DirectoryStream<Path> stages = Files.newDirectoryStream(directory, prefix+"-stage-*.tmp")) {
            for (Path stage : stages) {
                RuleParser.checkInterrupted();
                if (Files.isRegularFile(stage, LinkOption.NOFOLLOW_LINKS)) Files.deleteIfExists(stage);
            }
        }
        Path temporary = Files.createTempFile(directory, prefix+"-stage-", ".tmp");
        try {
            try (FileOutputStream stream = new FileOutputStream(temporary.toFile()); DataOutputStream out = new DataOutputStream(stream)) {
                out.writeInt(mandate!=null?MANDATED_ADVERTISING_MAGIC:magic);
                if(mandate!=null){out.writeShort(mandate.length);out.write(mandate);}
                else if(trust!=null)out.write(trust.checkpointIdentity());
                out.writeLong(sequence); out.writeLong(expires); out.writeInt(content.length);
                out.write(hash); out.writeShort(sig.length); out.write(sig); out.write(content);
                out.flush(); stream.getFD().sync();
            }
            RuleParser.checkInterrupted();
            probe.checkpoint(false);
            RuleParser.checkInterrupted();
            // No non-atomic fallback. Directory durability is platform-dependent.
            Files.move(temporary, state, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            probe.checkpoint(true);
            try (FileChannel dir = FileChannel.open(directory, StandardOpenOption.READ)) { dir.force(true); }
        } finally { Files.deleteIfExists(temporary); }
    }
}
