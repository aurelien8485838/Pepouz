package fr.bloquepub.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.*;

public final class SecurityRulePublicationTest {
    private static int checks;
    interface Attempt { void run() throws Exception; }
    static void ok(boolean b) { if (!b) throw new AssertionError("publication " + checks); checks++; }
    static void reject(Attempt a) throws Exception {
        try { a.run(); throw new AssertionError("accepted invalid publication"); } catch (IOException expected) { checks++; }
    }
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("rule-publication-test");
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); KeyPair k = g.generateKeyPair();
            byte[] body = "malware.example\nallow.example\n".getBytes(StandardCharsets.US_ASCII);
            AtomicLong now = new AtomicLong(100);
            SecurityFeedCoordinator c = new SecurityFeedCoordinator(dir,"synthetic","https://feed.example/list",k.getPublic(),
                    Set.of("obsolete.example"),Set.of(),now::get,(url,m)->body);
            c.update("synthetic",1,200,body.length,SecurityFeedStoreTest.hash(body),SecurityFeedStoreTest.sign(k,1,200,body));
            SecurityRulePublication gate = new SecurityRulePublication("synthetic","https://feed.example/list",k.getPublic());
            SecurityRulePublication.Generation a = gate.beginBaseChange();
            SecurityRulePublication.Generation b = gate.beginBaseChange();
            reject(()->gate.installBase(a,Set.of("old.example"),Set.of()));
            Set<String> deny = new HashSet<>(Set.of("ads.example")), allow = new HashSet<>(Set.of("allow.example"));
            SecurityRulePublication.Inputs first = gate.installBase(b,deny,allow);
            deny.clear(); allow.clear();
            reject(()->gate.installBase(b,Set.of(),Set.of()));
            ok(gate.current().index.blocked("ads.example")); ok(gate.current().manifest==null);
            c.publishCurrent(gate,first);
            SecurityRulePublication.State initial = gate.current();
            ok(initial.index.blocked("malware.example")); ok(initial.index.blocked("ads.example"));
            ok(initial.index.blocked("allow.example")); ok(!initial.index.blocked("obsolete.example"));
            ok(initial.manifest.sequence()==1); ok(initial.manifest.expires()==200);
            // Legacy candidates are not tied to an installed baseline.
            reject(()->gate.publish(first,c.recoverCandidate(),now.get())); ok(gate.current()==initial);
            SecurityRulePublication.Generation next = gate.beginBaseChange();
            reject(()->c.publishCurrent(gate,first)); ok(gate.current()==initial);
            reject(()->gate.installBase(next,Set.of("newads.example"),Set.of())); ok(gate.current()==initial);
            gate.disableProtection();
            ok(gate.current().protection==SecurityRulePublication.Protection.DISABLED);
            SecurityRulePublication.Inputs second = gate.installBase(gate.beginBaseChange(),Set.of("newads.example"),Set.of("malware.example"));
            ok(gate.current().manifest==null); ok(!gate.current().index.blocked("ads.example"));
            reject(()->c.publishCurrent(gate,first));
            c.publishCurrent(gate,second);
            ok(gate.current().index.blocked("malware.example")); ok(gate.current().index.blocked("allow.example"));
            ok(gate.current().index.blocked("newads.example")); ok(!gate.current().index.blocked("obsolete.example"));
            SecurityRulePublication other = new SecurityRulePublication("synthetic","https://feed.example/list",k.getPublic());
            other.installBase(other.beginBaseChange(),Set.of(),Set.of());
            reject(()->c.publishCurrent(other,second));
            SecurityRulePublication wrongSource = new SecurityRulePublication("different","https://feed.example/list",k.getPublic());
            SecurityRulePublication.Inputs wrongInputs = wrongSource.installBase(wrongSource.beginBaseChange(),Set.of(),Set.of());
            reject(()->c.publishCurrent(wrongSource,wrongInputs)); ok(wrongSource.current().manifest==null);
            SecurityRulePublication.State saved = gate.current();
            now.set(200); reject(()->c.publishCurrent(gate,second)); ok(gate.current()==saved);
            now.set(100); Thread.currentThread().interrupt();
            try { reject(()->c.publishCurrent(gate,second)); } finally { Thread.interrupted(); }
            ok(gate.current()==saved);
            // Change the baseline during reconstruction, before the final publication callback.
            AtomicInteger ticks = new AtomicInteger();
            SecurityFeedCoordinator racing = new SecurityFeedCoordinator(dir,"synthetic","https://feed.example/list",k.getPublic(),
                    Set.of(),Set.of(),()->{if(ticks.incrementAndGet()==3)gate.beginBaseChange();return 100;},(url,m)->body);
            reject(()->racing.publishCurrent(gate,second)); ok(gate.current()==saved);
            gate.disableProtection();
            SecurityRulePublication.Inputs third = gate.installBase(gate.beginBaseChange(),Set.of(),Set.of());
            byte[] updated = "updated.example\n".getBytes(StandardCharsets.US_ASCII);
            SecurityFeedCoordinator newer = new SecurityFeedCoordinator(dir,"synthetic","https://feed.example/list",k.getPublic(),
                    Set.of(),Set.of(),now::get,(url,m)->updated);
            newer.update("synthetic",2,300,updated.length,SecurityFeedStoreTest.hash(updated),SecurityFeedStoreTest.sign(k,2,300,updated));
            newer.publishCurrent(gate,third); ok(gate.current().manifest.sequence()==2);
            Path oldDir = Files.createDirectory(dir.resolve("old"));
            SecurityFeedCoordinator older = new SecurityFeedCoordinator(oldDir,"synthetic","https://feed.example/list",k.getPublic(),
                    Set.of(),Set.of(),now::get,(url,m)->body);
            older.update("synthetic",1,200,body.length,SecurityFeedStoreTest.hash(body),SecurityFeedStoreTest.sign(k,1,200,body));
            gate.disableProtection();
            SecurityRulePublication.Inputs fourth = gate.installBase(gate.beginBaseChange(),Set.of(),Set.of());
            reject(()->older.publishCurrent(gate,fourth)); ok(gate.current().manifest==null);
            // Same sequence with different signed content is rejected too.
            older.update("synthetic",2,300,body.length,SecurityFeedStoreTest.hash(body),SecurityFeedStoreTest.sign(k,2,300,body));
            reject(()->older.publishCurrent(gate,fourth)); ok(gate.current().manifest==null);
            newer.publishCurrent(gate,fourth); ok(gate.current().index.blocked("updated.example"));
            SecurityRulePublication.State before = gate.current();
            SecurityRulePublication.Inputs protectedInputs = gate.prepareBase(gate.beginBaseChange(),
                    Set.of("freshads.example"),Set.of("updated.example"));
            ok(gate.current()==before);
            reject(()->older.installProtectedBase(gate,protectedInputs));
            ok(gate.current()==before);
            newer.installProtectedBase(gate,protectedInputs);
            ok(gate.current().manifest.sequence()==2);
            ok(gate.current().index.blocked("freshads.example"));
            ok(gate.current().index.blocked("updated.example"));
            reject(()->newer.installProtectedBase(gate,protectedInputs));
            SecurityRulePublication.Inputs expiryInputs = gate.prepareBase(gate.beginBaseChange(),
                    Set.of("freshads.example"),Set.of());
            newer.installProtectedBase(gate,expiryInputs);
            SecurityRulePublication.State active = gate.current(299);
            ok(active.index.blocked("updated.example"));
            ok(gate.current(299).generation==active.generation);
            SecurityRulePublication.State expired=gate.current(300);
            ok(expired.generation!=active.generation);
            ok(expired.manifest==null); ok(expired.protection==SecurityRulePublication.Protection.EXPIRED); ok(!expired.index.blocked("updated.example"));
            ok(expired.index.blocked("freshads.example"));
            ok(gate.current(100)==expired);
            now.set(300);reject(()->newer.publishCurrent(gate,expiryInputs));
            now.set(100);
            SecurityRulePublication clockGate=new SecurityRulePublication("synthetic","https://feed.example/list",k.getPublic());
            SecurityRulePublication.Inputs ci=clockGate.prepareBase(clockGate.beginBaseChange(),Set.of("base.example"),Set.of());
            newer.installProtectedBase(clockGate,ci);
            ok(clockGate.current(150).index.blocked("updated.example"));
            ok(clockGate.current(149).index.blocked("updated.example"));
            ok(clockGate.current(-1).manifest==null); ok(clockGate.current(-1).protection==SecurityRulePublication.Protection.CLOCK_INVALID);
            ok(clockGate.current(150).index.blocked("base.example"));
            ok(!clockGate.current(150).index.blocked("updated.example"));
            SecurityRulePublication.Inputs stale=clockGate.prepareBase(clockGate.beginBaseChange(),Set.of(),Set.of());
            clockGate.beginBaseChange();
            reject(()->newer.installProtectedBase(clockGate,stale));
            ok(clockGate.current().index.blocked("base.example"));
            // Same source identifier does not authorize another endpoint or signing key.
            SecurityRulePublication pinned=new SecurityRulePublication("synthetic","https://feed.example/list",k.getPublic());
            SecurityRulePublication.Inputs pin=pinned.installBase(pinned.beginBaseChange(),Set.of("base.example"),Set.of());
            Object originalToken=pinned.current().generation;
            SecurityFeedCoordinator wrongEndpoint=new SecurityFeedCoordinator(dir,"synthetic","https://other.example/list",k.getPublic(),
                    Set.of(),Set.of(),now::get,(url,m)->updated);
            reject(()->wrongEndpoint.publishCurrent(pinned,pin));
            Path wrongKeyDir=Files.createDirectory(dir.resolve("wrong-key"));
            KeyPair otherKey=g.generateKeyPair();
            SecurityFeedCoordinator wrongKey=new SecurityFeedCoordinator(wrongKeyDir,"synthetic","https://feed.example/list",otherKey.getPublic(),
                    Set.of(),Set.of(),now::get,(url,m)->updated);
            wrongKey.update("synthetic",3,400,updated.length,SecurityFeedStoreTest.hash(updated),SecurityFeedStoreTest.sign(otherKey,3,400,updated));
            reject(()->wrongKey.publishCurrent(pinned,pin));
            ok(pinned.current().generation==originalToken);
            newer.publishCurrent(pinned,pin);
            Object protectedToken=pinned.current(100).generation;
            ok(protectedToken!=originalToken);
            Object fallbackToken=pinned.current(300).generation;
            ok(fallbackToken!=originalToken && fallbackToken!=protectedToken);
            ok(pinned.current(301).generation==fallbackToken);
            ok(pinned.current(301).index.blocked("base.example"));
            // Host end-to-end test: signed state + policy + resolver generation, no network.
            now.set(100);
            Path cacheDir=Files.createDirectory(dir.resolve("cache"));
            byte[] cacheBody="a.com\n".getBytes(StandardCharsets.US_ASCII);
            SecurityFeedCoordinator cacheFeed=new SecurityFeedCoordinator(cacheDir,"synthetic","https://feed.example/list",k.getPublic(),
                    Set.of(),Set.of(),now::get,(url,m)->cacheBody);
            cacheFeed.update("synthetic",1,200,cacheBody.length,SecurityFeedStoreTest.hash(cacheBody),SecurityFeedStoreTest.sign(k,1,200,cacheBody));
            SecurityRulePublication live=new SecurityRulePublication("synthetic","https://feed.example/list",k.getPublic());
            SecurityRulePublication.Inputs li=live.installBase(live.beginBaseChange(),Set.of("ads.example"),Set.of());
            byte[] query=NetworkTest.query();
            AtomicInteger upstreamCalls=new AtomicInteger();
            Resolver resolver=new Resolver(x->{upstreamCalls.incrementAndGet();return NetworkTest.answer(x,30);},()->0,()->live.current(now::get).generation);
            NetworkDiagnostics stats=new NetworkDiagnostics();
            ok((DnsPolicy.resolveCurrent(query,()->live.current(now::get),resolver,stats,0,()->0)[3]&15)==0);
            ok(upstreamCalls.get()==1);
            cacheFeed.publishCurrent(live,li);
            for(int channel=0;channel<4;channel++) {
                ok((DnsPolicy.resolveCurrent(query,()->live.current(now::get),resolver,stats,channel,()->0)[3]&15)==3);
            }
            ok(upstreamCalls.get()==1);
            now.set(200);
            ok((DnsPolicy.resolveCurrent(query,()->live.current(now::get),resolver,stats,0,()->0)[3]&15)==0);
            ok(upstreamCalls.get()==2); // Must not reuse the answer cached before activation.
            ok(live.current(now.get()).index.blocked("ads.example"));
            System.out.println("SecurityRulePublication: "+checks+" assertions OK");
        } finally { try (java.util.stream.Stream<Path> files=Files.walk(dir)) {
            for(Path p: (Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator) Files.deleteIfExists(p);
        } }
    }
}
