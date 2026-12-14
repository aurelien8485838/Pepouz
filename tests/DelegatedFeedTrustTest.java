package fr.bloquepub.app;
import java.io.IOException;
import java.security.*;
import java.nio.charset.StandardCharsets;

public final class DelegatedFeedTrustTest {
    interface Checked{void run()throws Exception;}
    static void reject(Checked c)throws Exception{try{c.run();throw new AssertionError("accepted invalid delegation");}catch(IOException expected){}}
    static byte[] hash(byte[] b)throws Exception{return MessageDigest.getInstance("SHA-256").digest(b);}
    static byte[] sign(PrivateKey k,byte[] b)throws Exception{Signature s=Signature.getInstance("SHA256withRSA");s.initSign(k);s.update(b);return s.sign();}
    static SecurityManifestWire.Declaration declaration(SecurityFeedManifest.Family f,String source,long seq,long expiry,PrivateKey k)throws Exception{
        byte[] body="ads.example.com\n".getBytes(StandardCharsets.US_ASCII);
        byte[] canonical=SecurityFeedManifest.canonical(f,source,seq,expiry,body.length,hash(body));
        StringBuilder wire=new StringBuilder(new String(canonical,StandardCharsets.US_ASCII));
        for(byte v:sign(k,canonical))wire.append(String.format(java.util.Locale.ROOT,"%02x",v&255));
        wire.append('\n');
        return SecurityManifestWire.decode(f,wire.toString().getBytes(StandardCharsets.US_ASCII));
    }
    public static void main(String[] args)throws Exception{
        KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);
        KeyPair root=generator.generateKeyPair(),ads=generator.generateKeyPair(),peer=generator.generateKeyPair();
        long now=1796659200000L,expiry=now+3600000;
        var family=SecurityFeedManifest.Family.ADVERTISING;
        byte[] canonical=DelegatedFeedTrust.canonical(family,"test",ads.getPublic(),1,4,now,expiry);
        byte[] checkpoint=hash(canonical),pin=hash(root.getPublic().getEncoded()),signature=sign(root.getPrivate(),canonical);
        var trust=DelegatedFeedTrust.verify(family,"test",ads.getPublic(),root.getPublic(),pin,1,4,now,expiry,now,checkpoint,signature);
        var good=declaration(family,"test",5,expiry,ads.getPrivate());
        if(trust.verifyFeed(good,4,now).sequence()!=5)throw new AssertionError();
        reject(()->trust.verifyFeed(good,5,now));
        reject(()->trust.verifyFeed(good,4,expiry));
        reject(()->trust.verifyFeed(declaration(family,"test",6,expiry+1,ads.getPrivate()),4,now));
        reject(()->trust.verifyFeed(declaration(family,"other",6,expiry,ads.getPrivate()),4,now));
        reject(()->trust.verifyFeed(declaration(family,"test",6,expiry,peer.getPrivate()),4,now));
        reject(()->trust.verifyFeed(declaration(SecurityFeedManifest.Family.SECURITY,"test",6,expiry,ads.getPrivate()),4,now));
        reject(()->DelegatedFeedTrust.verify(family,"test",ads.getPublic(),root.getPublic(),pin,2,4,now,expiry,now,checkpoint,signature));
        reject(()->DelegatedFeedTrust.verify(family,"test",peer.getPublic(),root.getPublic(),pin,1,4,now,expiry,now,checkpoint,signature));
        reject(()->DelegatedFeedTrust.verify(family,"test",root.getPublic(),root.getPublic(),pin,1,4,now,expiry,now,checkpoint,signature));
        reject(()->DelegatedFeedTrust.verify(family,"test",ads.getPublic(),root.getPublic(),new byte[32],1,4,now,expiry,now,checkpoint,signature));
        reject(()->DelegatedFeedTrust.verify(family,"test",ads.getPublic(),root.getPublic(),pin,1,4,now,expiry,now,checkpoint,new byte[256]));
        java.nio.file.Path dir=java.nio.file.Files.createTempDirectory("delegated-store-test");
        try{
            byte[] body="ads.example.com\n".getBytes(StandardCharsets.US_ASCII);
            SecurityFeedStore store=new SecurityFeedStore(dir,trust);
            store.commit(now,good.sequence,good.expires,good.digest(),good.signature(),body);
            if(store.snapshot(now).manifest.sequence()!=5)throw new AssertionError("Missing delegated record");
            if(!new SecurityFeedStore(dir,trust).snapshot(now).domains.contains("ads.example.com"))
                throw new AssertionError("Missing recovered domain");
            var excessive=declaration(family,"test",6,expiry+1,ads.getPrivate());
            reject(()->store.commit(now,excessive.sequence,excessive.expires,excessive.digest(),excessive.signature(),body));
            reject(()->store.snapshot(expiry));
            if(store.floor()!=5)throw new AssertionError("Rejected update changed rollback floor");
            var next=declaration(family,"test",6,expiry,ads.getPrivate());
            store.commit(now,next.sequence,next.expires,next.digest(),next.signature(),body);
            if(store.snapshot(now).manifest.sequence()!=6)throw new AssertionError("Renewal failed");
            java.util.concurrent.atomic.AtomicLong clock=new java.util.concurrent.atomic.AtomicLong(now);
            java.util.concurrent.atomic.AtomicInteger downloads=new java.util.concurrent.atomic.AtomicInteger();
            var coordinator=new SecurityFeedCoordinator(dir,trust,"https://example.invalid/body",
                java.util.Collections.emptySet(),java.util.Collections.emptySet(),clock::get,(url,m)->{
                    downloads.incrementAndGet();return body;
                });
            if(coordinator.renewAdvertising(next)!=SecurityFeedCoordinator.RenewalResult.UNCHANGED||downloads.get()!=0)
                throw new AssertionError("Same generation downloaded");
            var newer=declaration(family,"test",7,expiry,ads.getPrivate());
            if(coordinator.renewAdvertising(newer)!=SecurityFeedCoordinator.RenewalResult.UPDATED||downloads.get()!=1)
                throw new AssertionError("Delegated renewal failed");
            var outside=declaration(family,"test",8,expiry+1,ads.getPrivate());
            reject(()->coordinator.renewAdvertising(outside));
            if(downloads.get()!=1||store.floor()!=7)throw new AssertionError("Rejected request downloaded or changed state");
            var wrong=declaration(family,"test",8,expiry,peer.getPrivate());
            reject(()->coordinator.renewAdvertising(wrong));
            if(downloads.get()!=1)throw new AssertionError("Untrusted download");
            clock.set(expiry);
            reject(()->coordinator.renewAdvertising(newer));
            reject(()->coordinator.advertisingSnapshot());
            if(store.floor()!=7)throw new AssertionError("Expired rollback floor lost");
            long later=expiry, newExpiry=later+3600000;
            byte[] replacementMessage=DelegatedFeedTrust.canonical(family,"test",peer.getPublic(),2,7,later,newExpiry);
            var replacement=DelegatedFeedTrust.verify(family,"test",peer.getPublic(),root.getPublic(),pin,
                2,7,later,newExpiry,later,hash(replacementMessage),sign(root.getPrivate(),replacementMessage));
            var rotated=new SecurityFeedStore(dir,replacement);
            var newRecord=declaration(family,"test",8,newExpiry,peer.getPrivate());
            var oldSigned=declaration(family,"test",8,newExpiry,ads.getPrivate());
            reject(()->rotated.rotateDelegated(trust,later,oldSigned,body));
            reject(()->rotated.rotateDelegated(trust,later,newRecord,"wrong.example.com\n".getBytes(StandardCharsets.US_ASCII)));
            if(store.floor()!=7)throw new AssertionError("Failed rotation changed old record");
            rotated.rotateDelegated(trust,later,newRecord,body);
            if(rotated.snapshot(later).manifest.sequence()!=8)throw new AssertionError("Rotation lost sequence");
            reject(()->store.snapshot(later));
            reject(()->rotated.rotateDelegated(trust,later,newRecord,body));
            var lowerMessage=DelegatedFeedTrust.canonical(family,"test",peer.getPublic(),2,6,later,newExpiry);
            var lower=DelegatedFeedTrust.verify(family,"test",peer.getPublic(),root.getPublic(),pin,
                2,6,later,newExpiry,later,hash(lowerMessage),sign(root.getPrivate(),lowerMessage));
            reject(()->lower.requireRotationFrom(trust,7,later));
            reject(()->trust.requireRotationFrom(replacement,8,later));
            // Even another correctly signed delegation for the same key cannot open
            // this generation unless it is the exact accepted checkpoint.
            byte[] alternateMessage=DelegatedFeedTrust.canonical(family,"test",peer.getPublic(),3,7,later,newExpiry);
            var alternate=DelegatedFeedTrust.verify(family,"test",peer.getPublic(),root.getPublic(),pin,
                3,7,later,newExpiry,later,hash(alternateMessage),sign(root.getPrivate(),alternateMessage));
            var alternateStore=new SecurityFeedStore(dir,alternate);
            reject(()->alternateStore.snapshot(later));
            reject(()->alternateStore.commit(later,9,newExpiry,newRecord.digest(),
                declaration(family,"test",9,newExpiry,peer.getPrivate()).signature(),body));
            reject(()->new SecurityFeedStore(dir,"test",peer.getPublic(),family).snapshot(later));
            if(new SecurityFeedStore(dir,replacement).snapshot(later).manifest.sequence()!=8)
                throw new AssertionError("Checkpoint not retained");
            java.nio.file.Path recordPath=dir.resolve("advertising-feed.bin");
            byte[] saved=java.nio.file.Files.readAllBytes(recordPath);
            byte[] corrupt=saved.clone();corrupt[4]^=1;
            java.nio.file.Files.write(recordPath,corrupt);
            reject(()->new SecurityFeedStore(dir,replacement).snapshot(later));
            java.nio.file.Files.write(recordPath,saved);
            if(rotated.snapshot(later).manifest.sequence()!=8)throw new AssertionError("Checkpoint recovery failed");
        }finally{
            try(var files=java.nio.file.Files.list(dir)){
                for(var file:files.toArray(java.nio.file.Path[]::new))java.nio.file.Files.delete(file);
            }
            java.nio.file.Files.delete(dir);
        }
        System.out.println("DelegatedFeedTrustTest OK");
    }
}
