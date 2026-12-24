package fr.pepouz.app;

import java.io.IOException;
import java.nio.file.*;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Set;

/** Host integration: signed body -> atomic store -> compact index -> renewal. */
public final class LargeSignedFeedTest {
    static int checks;
    static void check(boolean ok) { if (!ok) throw new AssertionError("check " + checks); checks++; }
    interface Attempt { void run() throws IOException; }
    static void reject(Attempt action) throws IOException {
        try { action.run(); throw new AssertionError("unexpected acceptance"); }
        catch (IOException expected) { checks++; }
    }
    static SecurityFeedStore store(Path root, String family, Path state) throws Exception {
        PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(
                Files.readAllBytes(root.resolve(family+".der"))));
        return new SecurityFeedStore(state,"qualification",key,SecurityFeedManifest.Family.valueOf(family.toUpperCase(java.util.Locale.ROOT)));
    }
    static void commit(SecurityFeedStore store, Path root, String family, int seq, boolean damage) throws IOException {
        var d=SecurityManifestWire.decode(SecurityFeedManifest.Family.valueOf(family.toUpperCase(java.util.Locale.ROOT)),
                Files.readAllBytes(root.resolve(family+"-"+seq+".manifest")));
        byte[] body=Files.readAllBytes(root.resolve(family+".body"));
        if(damage) body[0]^=1;
        store.commit(100,d.sequence,d.expires,d.digest(),d.signature(),body);
    }
    static FilterIndex build(SecurityFeedStore ad, SecurityFeedStore cyber, int expectedAds, int expectedCyber) throws IOException {
        Set<String> a=ad.load(100), c=cyber.load(100);
        check(a.size()==expectedAds); check(c.size()==expectedCyber);
        FilterIndex index=SecurityDomainFeed.candidate(a,Set.of(),c);
        for(String d:c) {check(index.decision(d)==FilterIndex.Decision.SECURITY); check(index.decision("x."+d)==FilterIndex.Decision.SECURITY);}
        FilterIndex onlyAds=index.withoutSecurity();
        for(String d:a) {check(onlyAds.decision(d)==FilterIndex.Decision.ADVERTISING); check(onlyAds.decision("x."+d)==FilterIndex.Decision.ADVERTISING);}
        check(!index.blocked("pepouz-capacity-negative.invalid"));
        return index;
    }
    public static void main(String[] args) throws Exception {
        Path root=Path.of(args[0]), state=Files.createDirectory(root.resolve("state"));
        int expectedCyber=Integer.parseInt(args[1]), expectedAds=Integer.parseInt(args[2]);
        var cyber=store(root,"security",state); var ads=store(root,"advertising",state);
        commit(cyber,root,"security",2,false); commit(ads,root,"advertising",2,false);
        FilterIndex old=build(ads,cyber,expectedAds,expectedCyber);
        reject(()->commit(cyber,root,"security",3,true)); check(cyber.floor()==2); check(ads.floor()==2);
        commit(cyber,root,"security",3,false); commit(ads,root,"advertising",3,false);
        reject(()->commit(cyber,root,"security",2,false)); reject(()->commit(ads,root,"advertising",2,false));
        var reopenedCyber=store(root,"security",state); var reopenedAds=store(root,"advertising",state);
        check(reopenedCyber.floor()==3); check(reopenedAds.floor()==3);
        FilterIndex next=build(reopenedAds,reopenedCyber,expectedAds,expectedCyber);
        check(old.payloadBytes()==next.payloadBytes()); // Both indexes remain live through replacement.
        reject(()->reopenedCyber.load(300)); reject(()->reopenedAds.load(300));
        check(reopenedCyber.floor()==3); check(reopenedAds.floor()==3);
        System.out.printf("Signed store + index: cyber=%d ads=%d checks=%d packed_bytes=%d%n",expectedCyber,expectedAds,checks,next.payloadBytes());
    }
}
