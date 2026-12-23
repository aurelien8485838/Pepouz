package fr.bloquepub.app;
import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.*;
public final class SecurityRenewalTest {
    static int checks;
    interface Attempt {void run() throws Exception;}
    static void ok(boolean b){if(!b)throw new AssertionError("renewal "+checks);checks++;}
    static void reject(Attempt a)throws Exception{try{a.run();throw new AssertionError("accepted");}catch(IOException expected){ok(true);}}
    static byte[] envelope(KeyPair key,long seq,long expires,byte[] body)throws Exception{
        byte[] digest=MessageDigest.getInstance("SHA-256").digest(body);
        Signature s=Signature.getInstance("SHA256withRSA");s.initSign(key.getPrivate());
        s.update(SecurityFeedManifest.canonical("synthetic",seq,expires,body.length,digest));
        return SecurityManifestWire.encode("synthetic",seq,expires,body.length,digest,s.sign());
    }
    public static void main(String[] args)throws Exception{
        Path dir=Files.createTempDirectory("renewal-test");
        try{
            KeyPairGenerator g=KeyPairGenerator.getInstance("RSA");g.initialize(2048);KeyPair k=g.generateKeyPair();
            byte[] body="bad.example\n".getBytes(StandardCharsets.US_ASCII);
            byte[] e1=envelope(k,1,200,body),e2=envelope(k,2,300,body);
            AtomicInteger manifests=new AtomicInteger(), bodies=new AtomicInteger();AtomicLong clock=new AtomicLong(100);
            String endpoint="https://feed.example/manifest";
            RuleRuntime.ManifestDownload fetch=(family,u)->{ok(family==SecurityFeedManifest.Family.SECURITY&&u.equals(endpoint));manifests.incrementAndGet();return e1;};
            RuleRuntime r=new RuleRuntime(dir,"synthetic","https://feed.example/body",k.getPublic(),clock::get,(u,m)->{bodies.incrementAndGet();return body;},endpoint);
            reject(()->new RuleRuntime().renewSecurity(true,fetch));
            reject(()->r.renewSecurity(true,fetch));ok(manifests.get()==0);
            r.replaceBase(Set.of("ads.example"),Set.of("safe.bad.example"),false,()->{});
            reject(()->r.renewSecurity(false,fetch));reject(()->new RuleRuntime(dir,"synthetic","https://feed.example/body",k.getPublic(),clock::get,(u,m)->body,"http://feed.example/manifest"));
            Files.createDirectory(dir.resolve("offline"));
            RuleRuntime offline=new RuleRuntime(dir.resolve("offline"),"synthetic","https://feed.example/body",k.getPublic(),clock::get,(u,m)->body);
            offline.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
            reject(()->offline.renewSecurity(true,fetch));ok(manifests.get()==0);
            ok(r.renewSecurity(true,fetch)==SecurityFeedCoordinator.RenewalResult.UPDATED);
            ok(bodies.get()==1);ok(r.current().blocked("bad.example"));ok(r.current().blocked("safe.bad.example"));ok(r.current().blocked("ads.example"));
            SecurityRulePublication.State prior=r.current();
            Path record=dir.resolve("security-feed.bin");
            Files.setLastModifiedTime(record,java.nio.file.attribute.FileTime.fromMillis(5000));
            var stamp=Files.getLastModifiedTime(record);
            byte[] stored=Files.readAllBytes(record);
            // Same signed declaration is a successful check, not an update or a rewrite.
            for(int i=0;i<3;i++) {
                ok(r.renewSecurity(true,fetch)==SecurityFeedCoordinator.RenewalResult.UNCHANGED);
                ok(bodies.get()==1&&r.current()==prior);
                ok(Files.getLastModifiedTime(record).equals(stamp));
                ok(Arrays.equals(stored,Files.readAllBytes(record)));
            }
            // Explicit refresh and direct store updates retain their strict anti-rollback contract.
            reject(()->r.refreshSecurity(e1));ok(r.current()==prior&&bodies.get()==1);
            byte[] forged=e1.clone();forged[forged.length-2]=forged[forged.length-2]=='0'?(byte)'1':(byte)'0';
            reject(()->r.renewSecurity(true,(family,u)->forged));
            byte[] conflictExpiry=envelope(k,1,201,body);
            byte[] conflictBody=envelope(k,1,200,"new.example\n".getBytes(StandardCharsets.US_ASCII));
            reject(()->r.renewSecurity(true,(family,u)->conflictExpiry));
            reject(()->r.renewSecurity(true,(family,u)->conflictBody));
            byte[] otherKey=envelope(g.generateKeyPair(),1,200,body);
            reject(()->r.renewSecurity(true,(family,u)->otherKey));
            ok(r.current()==prior&&bodies.get()==1&&Files.getLastModifiedTime(record).equals(stamp));
            // On-disk corruption cannot be concealed by a successful manifest check.
            byte[] corrupt=stored.clone();corrupt[corrupt.length-1]^=1;
            Files.write(record,corrupt);
            reject(()->r.renewSecurity(true,fetch));ok(bodies.get()==1&&r.current()==prior);
            Files.write(record,stored);
            reject(()->r.renewSecurity(true,(family,u)->new byte[]{1}));ok(r.current()==prior);
            reject(()->r.renewSecurity(true,(family,u)->{throw new IOException("offline");}));ok(r.current()==prior);
            reject(()->r.renewSecurity(true,(family,u)->{Thread.currentThread().interrupt();return e2;}));Thread.interrupted();ok(bodies.get()==1&&r.current()==prior);
            reject(()->r.renewSecurity(true,(family,u)->{r.renewSecurity(true,fetch);return e2;}));ok(r.current()==prior);
            // Simulate a cooperating writer that committed the next authenticated record,
            // but did not yet publish it to this runtime (e.g. ambiguous previous commit).
            SecurityManifestWire.Declaration d=SecurityManifestWire.decode(e2);
            SecurityFeedCoordinator c=new SecurityFeedCoordinator(dir,"synthetic","https://feed.example/body",k.getPublic(),Set.of(),Set.of(),clock::get,(u,m)->body);
            c.update(d.source,d.sequence,d.expires,d.length,d.digest(),d.signature());
            ok(r.current()==prior);
            ok(r.renewSecurity(true,(family,u)->e2)==SecurityFeedCoordinator.RenewalResult.RECOVERED);
            ok(bodies.get()==1&&r.current().manifest.sequence()==2);ok(r.current().generation()!=prior.generation());
            SecurityRulePublication.State second=r.current();
            reject(()->r.renewSecurity(true,fetch));ok(r.current()==second&&bodies.get()==1);
            ok(r.renewSecurity(true,(family,u)->e2)==SecurityFeedCoordinator.RenewalResult.UNCHANGED);ok(r.current()==second);
            // A normal new sequence downloads once and preserves the advertising baseline.
            byte[] e3=envelope(k,3,400,body);
            ok(r.renewSecurity(true,(family,u)->e3)==SecurityFeedCoordinator.RenewalResult.UPDATED);
            ok(bodies.get()==2&&r.current().manifest.sequence()==3&&r.current().blocked("ads.example"));
            clock.set(400);ok(r.current().blocked("ads.example")&&!r.current().blocked("bad.example"));
            reject(()->r.renewSecurity(true,(family,u)->e3));ok(bodies.get()==2);
            // A date put right never revives the list by itself; an authenticated check of the stored record does.
            clock.set(350);ok(r.current().manifest==null);
            ok(r.renewSecurity(true,(family,u)->e3)==SecurityFeedCoordinator.RenewalResult.RECOVERED&&bodies.get()==2&&r.current().manifest.sequence()==3);
        }finally{try(var paths=Files.walk(dir)){for(Path p:paths.sorted(Comparator.reverseOrder()).toList())Files.delete(p);}}
        System.out.println("SecurityRenewal: "+checks+" assertions OK");
    }
}
