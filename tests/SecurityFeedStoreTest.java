package fr.pepouz.app;
import java.io.*;
import java.nio.file.*;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Comparator;

public final class SecurityFeedStoreTest {
    static int checks;
    interface Attempt { void run() throws Exception; }
    static void ok(boolean b) { if (!b) throw new AssertionError("store " + checks); checks++; }
    static void reject(Attempt a) throws Exception { try { a.run(); throw new AssertionError("accepted invalid record"); } catch (IOException e) { checks++; } }
    static byte[] hash(byte[] b) throws Exception { return MessageDigest.getInstance("SHA-256").digest(b); }
    static byte[] sign(KeyPair key,long seq,long expires,byte[] b) throws Exception {
        Signature s=Signature.getInstance("SHA256withRSA"); s.initSign(key.getPrivate());
        s.update(SecurityFeedManifest.canonical("synthetic",seq,expires,b.length,hash(b))); return s.sign();
    }
    public static void main(String[] args) throws Exception {
        Path dir=Files.createTempDirectory("feed-store-test");
        try {
            KeyPairGenerator g=KeyPairGenerator.getInstance("RSA"); g.initialize(2048); KeyPair k=g.generateKeyPair();
            SecurityFeedStore store=new SecurityFeedStore(dir,"synthetic",k.getPublic());
            byte[] a="first.example\n".getBytes(StandardCharsets.US_ASCII), b="second.example\n".getBytes(StandardCharsets.US_ASCII);
            byte[] sa=sign(k,1,200,a), sb=sign(k,2,300,b);
            ok(store.floor()==0); reject(()->store.load(100));
            long far=101+SecurityFeedManifest.MAX_REMAINING_MS;
            reject(()->store.commit(100,1,far,hash(a),sign(k,1,far,a),a));ok(store.floor()==0);
            // A valid record at the admission boundary retains its rollback floor even
            // if a later clock observation makes its remaining validity inadmissible.
            Path boundaryDir=Files.createDirectory(dir.resolve("boundary"));
            SecurityFeedStore boundary=new SecurityFeedStore(boundaryDir,"synthetic",k.getPublic());
            long edge=100+SecurityFeedManifest.MAX_REMAINING_MS;
            boundary.commit(100,1,edge,hash(a),sign(k,1,edge,a),a);
            ok(boundary.load(100).contains("first.example"));
            reject(()->boundary.load(99));ok(boundary.floor()==1);
            reject(()->boundary.load(edge));ok(boundary.floor()==1);
            store.commit(100,1,200,hash(a),sa,a); ok(store.floor()==1); ok(store.load(100).contains("first.example"));
            SecurityFeedStore reopened=new SecurityFeedStore(dir,"synthetic",k.getPublic());
            ok(reopened.floor()==1); reject(()->reopened.load(200)); ok(reopened.floor()==1);
            reject(()->reopened.commit(100,1,200,hash(a),sa,a));
            reject(()->reopened.commit(100,2,300,hash(b),sa,b));
            reject(()->reopened.commit(100,2,300,hash(a),sb,b));
            byte[] invalid="https://bad.example\n".getBytes(StandardCharsets.US_ASCII);
            reject(()->reopened.commit(100,2,300,hash(invalid),sign(k,2,300,invalid),invalid));
            ok(reopened.floor()==1); ok(reopened.load(100).contains("first.example"));
            Thread.currentThread().interrupt(); try { reject(()->reopened.commit(100,2,300,hash(b),sb,b)); } finally { Thread.interrupted(); }
            ok(reopened.floor()==1);
            Files.write(dir.resolve("security-stage-abandoned.tmp"),b);
            try (FileChannel c = FileChannel.open(dir.resolve("security-feed.lock"), StandardOpenOption.WRITE); FileLock l = c.lock()) {
                reject(()->reopened.commit(201,2,300,hash(b),sb,b));
                ok(store.floor()==1);
                ok(Files.exists(dir.resolve("security-stage-abandoned.tmp")));
            }
            reopened.commit(201,2,300,hash(b),sb,b);
            ok(!Files.exists(dir.resolve("security-stage-abandoned.tmp")));
            reject(()->store.commit(201,2,300,hash(b),sb,b)); ok(reopened.floor()==2); ok(reopened.load(201).contains("second.example")); ok(!reopened.load(201).contains("first.example"));
            reject(()->reopened.commit(201,1,200,hash(a),sa,a));
            byte[] third="third.example\n".getBytes(StandardCharsets.US_ASCII);
            byte[] h3=hash(third), s3=sign(k,3,400,third);
            SecurityFeedStore before=new SecurityFeedStore(dir,"synthetic",k.getPublic(), renamed->{if(!renamed)throw new IOException("injected before rename");});
            reject(()->before.commit(201,3,400,h3,s3,third));
            ok(reopened.floor()==2); ok(reopened.load(201).contains("second.example"));
            SecurityFeedStore after=new SecurityFeedStore(dir,"synthetic",k.getPublic(), renamed->{if(renamed)throw new IOException("injected after rename");});
            reject(()->after.commit(201,3,400,h3,s3,third));
            ok(reopened.floor()==3); ok(reopened.load(201).contains("third.example"));
            reject(()->reopened.commit(201,2,300,hash(b),sb,b));
            // Planned rotation with an expired old record. Preserve its sequence floor.
            Path rotationDir=Files.createDirectory(dir.resolve("rotation"));
            KeyPair next=g.generateKeyPair(), wrong=g.generateKeyPair();
            SecurityFeedStore oldStore=new SecurityFeedStore(rotationDir,"synthetic",k.getPublic());
            SecurityFeedStore newStore=new SecurityFeedStore(rotationDir,"synthetic",next.getPublic());
            oldStore.commit(100,5,200,hash(a),sign(k,5,200,a),a);
            byte[] newSig=sign(next,6,400,b);
            reject(()->newStore.load(100));
            reject(()->newStore.commit(201,6,400,hash(b),newSig,b));
            reject(()->newStore.migrateFrom(wrong.getPublic(),201,6,400,hash(b),newSig,b));
            reject(()->oldStore.migrateFrom(k.getPublic(),201,6,400,hash(b),sign(k,6,400,b),b));
            reject(()->newStore.migrateFrom(k.getPublic(),201,5,400,hash(b),sign(next,5,400,b),b));
            reject(()->newStore.migrateFrom(k.getPublic(),201,6,400,hash(b),sign(k,6,400,b),b));
            reject(()->newStore.migrateFrom(k.getPublic(),201,6,200,hash(b),sign(next,6,200,b),b));
            ok(oldStore.floor()==5);
            SecurityFeedStore failed=new SecurityFeedStore(rotationDir,"synthetic",next.getPublic(), renamed->{if(!renamed)throw new IOException("rotation fault");});
            reject(()->failed.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b));
            ok(oldStore.floor()==5);
            Path missingDir=Files.createDirectory(dir.resolve("rotation-missing"));
            SecurityFeedStore missing=new SecurityFeedStore(missingDir,"synthetic",next.getPublic());
            reject(()->missing.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b));
            ok(missing.floor()==0);
            Path rotationState=rotationDir.resolve("security-feed.bin");
            byte[] original=Files.readAllBytes(rotationState);
            byte[] corrupt=original.clone();corrupt[corrupt.length-1]^=1;
            Files.write(rotationState,corrupt);
            reject(()->newStore.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b));
            ok(java.util.Arrays.equals(corrupt,Files.readAllBytes(rotationState)));
            Files.write(rotationState,original);
            Thread.currentThread().interrupt();
            try{reject(()->newStore.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b));}finally{Thread.interrupted();}
            ok(oldStore.floor()==5);
            try(FileChannel c=FileChannel.open(rotationDir.resolve("security-feed.lock"),StandardOpenOption.WRITE);FileLock l=c.lock()){
                reject(()->newStore.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b));
            }
            ok(oldStore.floor()==5);
            newStore.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b);
            ok(newStore.floor()==6);ok(newStore.load(201).contains("second.example"));
            reject(()->oldStore.floor());
            reject(()->newStore.migrateFrom(k.getPublic(),201,7,400,hash(b),sign(next,7,400,b),b));
            reject(()->newStore.commit(201,7,400,hash(b),sign(k,7,400,b),b));
            reject(()->newStore.commit(201,6,400,hash(b),newSig,b));
            newStore.commit(201,7,400,hash(b),sign(next,7,400,b),b);ok(newStore.floor()==7);
            Path postDir=Files.createDirectory(dir.resolve("rotation-post"));
            SecurityFeedStore postOld=new SecurityFeedStore(postDir,"synthetic",k.getPublic());
            postOld.commit(100,5,200,hash(a),sign(k,5,200,a),a);
            SecurityFeedStore postNew=new SecurityFeedStore(postDir,"synthetic",next.getPublic(), renamed->{if(renamed)throw new IOException("rotation post-rename fault");});
            reject(()->postNew.migrateFrom(k.getPublic(),201,6,400,hash(b),newSig,b));
            SecurityFeedStore postRecovered=new SecurityFeedStore(postDir,"synthetic",next.getPublic());
            ok(postRecovered.floor()==6);ok(postRecovered.load(201).contains("second.example"));
            reject(()->postOld.floor());
            // Compromise is not ordinary rotation: a valid old-key signature can
            // poison the sequence floor. Never silently reset or overwrite it.
            Path poisonedDir=Files.createDirectory(dir.resolve("rotation-poisoned"));
            SecurityFeedStore poisonedOld=new SecurityFeedStore(poisonedDir,"synthetic",k.getPublic());
            SecurityFeedStore poisonedNew=new SecurityFeedStore(poisonedDir,"synthetic",next.getPublic());
            poisonedOld.commit(100,Long.MAX_VALUE,200,hash(a),sign(k,Long.MAX_VALUE,200,a),a);
            ok(poisonedOld.floor()==Long.MAX_VALUE);
            Path poisonedState=poisonedDir.resolve("security-feed.bin");
            byte[] poisonedBytes=Files.readAllBytes(poisonedState);
            reject(()->poisonedNew.load(100));
            reject(()->poisonedNew.commit(100,6,400,hash(b),newSig,b));
            reject(()->poisonedNew.migrateFrom(k.getPublic(),100,6,400,hash(b),newSig,b));
            reject(()->poisonedNew.migrateFrom(k.getPublic(),100,Long.MAX_VALUE,400,hash(b),sign(next,Long.MAX_VALUE,400,b),b));
            ok(java.util.Arrays.equals(poisonedBytes,Files.readAllBytes(poisonedState)));
            reject(()->poisonedOld.load(200));
            ok(poisonedOld.floor()==Long.MAX_VALUE);
            // Model a separately approved application update using a new source
            // namespace and key. This is a feasibility test, not a recovery API.
            Path freshDir=Files.createDirectory(dir.resolve("recovery-model"));
            String freshSource="synthetic-epoch2";
            SecurityFeedStore fresh=new SecurityFeedStore(freshDir,freshSource,next.getPublic());
            java.security.Signature signer=java.security.Signature.getInstance("SHA256withRSA");
            signer.initSign(next.getPrivate());
            signer.update(SecurityFeedManifest.canonical(freshSource,1,400,b.length,hash(b)));
            byte[] freshSig=signer.sign();
            reject(()->fresh.commit(100,6,400,hash(b),newSig,b));
            signer.initSign(k.getPrivate());
            signer.update(SecurityFeedManifest.canonical(freshSource,1,400,b.length,hash(b)));
            byte[] revokedSig=signer.sign();
            reject(()->fresh.commit(100,1,400,hash(b),revokedSig,b));
            fresh.commit(100,1,400,hash(b),freshSig,b);
            ok(fresh.floor()==1);ok(fresh.load(100).contains("second.example"));
            reject(()->fresh.commit(100,1,400,hash(b),freshSig,b));
            ok(java.util.Arrays.equals(poisonedBytes,Files.readAllBytes(poisonedState)));
            // The new advertising family deliberately uses the same source/key in this
            // test: even that cannot authorize cross-family replay. Operational keys must differ.
            Path familyDir=Files.createDirectory(dir.resolve("family"));
            var adFamily=SecurityFeedManifest.Family.ADVERTISING;
            SecurityFeedStore cyber=new SecurityFeedStore(familyDir,"synthetic",k.getPublic());
            SecurityFeedStore ads=new SecurityFeedStore(familyDir,"synthetic",k.getPublic(),adFamily);
            cyber.commit(100,5,200,hash(a),sign(k,5,200,a),a);
            ok(cyber.floor()==5&&ads.floor()==0);
            signer.initSign(k.getPrivate());
            signer.update(SecurityFeedManifest.canonical(adFamily,"synthetic",1,200,b.length,hash(b)));
            byte[] adSig=signer.sign();
            reject(()->ads.commit(100,1,200,hash(b),sign(k,1,200,b),b));
            reject(()->cyber.commit(100,6,200,hash(b),adSig,b));
            // Make the cross-family test at the exact same sequence and source as the signed record.
            Path otherFamily=Files.createDirectory(dir.resolve("family-replay"));
            SecurityFeedStore emptyCyber=new SecurityFeedStore(otherFamily,"synthetic",k.getPublic());
            reject(()->emptyCyber.commit(100,1,200,hash(b),adSig,b));
            Path cyberStage=familyDir.resolve("security-stage-retained.tmp");Files.write(cyberStage,new byte[]{1});
            try(FileChannel channel=FileChannel.open(familyDir.resolve("security-feed.lock"),StandardOpenOption.WRITE);FileLock lock=channel.lock()){
                ads.commit(100,1,200,hash(b),adSig,b);
            }
            ok(Files.exists(cyberStage));ok(ads.floor()==1&&cyber.floor()==5);
            ok(ads.load(100).contains("second.example")&&!ads.load(100).contains("first.example"));
            ok(ads.snapshot(100).manifest.family()==adFamily);
            ok(cyber.load(100).contains("first.example"));
            reject(()->ads.commit(100,1,200,hash(b),adSig,b));
            reject(()->ads.load(200));ok(ads.floor()==1);
            Path adState=familyDir.resolve("advertising-feed.bin");byte[] adSaved=Files.readAllBytes(adState);
            byte[] cyberSaved=Files.readAllBytes(familyDir.resolve("security-feed.bin"));
            Files.write(adState,cyberSaved);reject(ads::floor);
            // Changing the magic alone is insufficient: the signature is also family-bound.
            System.arraycopy(adSaved,0,cyberSaved,0,4);Files.write(adState,cyberSaved);reject(ads::floor);
            Files.write(adState,adSaved);ok(ads.floor()==1&&cyber.floor()==5);
            Path state=dir.resolve("security-feed.bin"); byte[] saved=Files.readAllBytes(state);
            Files.write(state,new byte[]{1,2}); reject(()->reopened.floor()); reject(()->reopened.commit(201,2,300,hash(b),sb,b));
            Files.write(state,saved); ok(reopened.floor()==3); saved[saved.length-1]^=1; Files.write(state,saved); reject(()->reopened.load(201));
            System.out.println("SecurityFeedStore: "+checks+" assertions OK");
        } finally { try (java.util.stream.Stream<Path> files=Files.walk(dir)) { for(Path p: (Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator) Files.deleteIfExists(p); } }
    }
}
