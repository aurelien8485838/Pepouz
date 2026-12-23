package fr.bloquepub.app;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Tests both the actual unconfigured runtime and the future trusted-provider lifecycle. */
public final class RuleRuntimeTest {
    private static int checks;
    interface Attempt {void run()throws Exception;}
    private static void ok(boolean b){if(!b)throw new AssertionError("runtime "+(checks+1));checks++;}
    private static void reject(Attempt attempt)throws Exception{
        try{attempt.run();throw new AssertionError("Expected rejection");}catch(IOException expected){ok(true);}
    }
    private static byte[] envelope(KeyPair key,SecurityFeedManifest.Family family,long sequence,long expires,byte[] body)throws Exception {
        byte[] hash=SecurityFeedStoreTest.hash(body);
        Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());
        signer.update(SecurityFeedManifest.canonical(family,"synthetic",sequence,expires,body.length,hash));
        return SecurityManifestWire.encode(family,"synthetic",sequence,expires,body.length,hash,signer.sign());
    }

    /** Integrated signed-only lifecycle: synthetic keys, local disk, no network. */
    private static void signedAdvertising(Path dir,KeyPair sk,KeyPair ak)throws Exception {
        Files.createDirectory(dir);
        String su="https://security.example/list",au="https://advertising.example/list",mu="https://advertising.example/manifest";
        AtomicLong now=new AtomicLong(100);
        byte[] sec="malware.example\noverlap.example\nsec-exception.example\n".getBytes(StandardCharsets.US_ASCII);
        byte[] ad1="ads.example\noverlap.example\nsec-exception.example\nad-exception.example\n".getBytes(StandardCharsets.US_ASCII);
        byte[] ad2="newads.example\noverlap.example\nsec-exception.example\nad-exception.example\n".getBytes(StandardCharsets.US_ASCII);
        byte[] ad3="pepouz:ads:scope:v1\ne:thirdads.example\ns:overlap.example\ne:ad-exception.example\n".getBytes(StandardCharsets.US_ASCII);
        AtomicReference<byte[]> currentAd=new AtomicReference<>(ad1);
        AtomicInteger bodies=new AtomicInteger(),writes=new AtomicInteger();
        SecurityFeedCoordinator.Download sd=(u,m)->{ok(u.equals(su));return sec;};
        SecurityFeedCoordinator.Download ad=(u,m)->{ok(u.equals(au));bodies.incrementAndGet();return currentAd.get();};
        SecurityFeedManifest.Family sf=SecurityFeedManifest.Family.SECURITY,af=SecurityFeedManifest.Family.ADVERTISING;
        reject(()->new RuleRuntime(dir,"synthetic",su,sk.getPublic(),now::get,sd,null,"synthetic",au,sk.getPublic(),ad,mu));
        reject(()->new RuleRuntime(dir,"synthetic",su,sk.getPublic(),now::get,sd,null,"synthetic",null,ak.getPublic(),ad,mu));
        RuleRuntime r=new RuleRuntime(dir,"synthetic",su,sk.getPublic(),now::get,sd,null,"synthetic",au,ak.getPublic(),ad,mu);
        Set<String> aa=Set.of("ad-exception.example","malware.example"),sa=Set.of("sec-exception.example");
        reject(()->r.replaceBase(Set.of("unsigned.example"),aa,sa,true,writes::incrementAndGet,true,true));
        ok(writes.get()==0&&!r.current().loaded);
        r.replaceBase(Set.of(),aa,sa,false,writes::incrementAndGet,true,true);
        ok(r.current().loaded&&r.current().advertisingEnabled&&!r.current().advertisingActive());
        ok(r.current().protection==SecurityRulePublication.Protection.UNAVAILABLE);
        ok(r.current().advertisingProtection==SecurityRulePublication.AdvertisingProtection.UNAVAILABLE);
        r.refreshSecurity(envelope(sk,sf,1,400,sec));
        SecurityRulePublication.State onlySecurity=r.current();
        ok(onlySecurity.protection==SecurityRulePublication.Protection.ACTIVE&&!onlySecurity.advertisingActive());
        ok(onlySecurity.decision("malware.example")==FilterIndex.Decision.SECURITY&&!onlySecurity.blocked("sec-exception.example"));
        byte[] one=envelope(ak,af,1,200,ad1),otherFamily=envelope(ak,sf,1,200,ad1),wrongKey=envelope(sk,af,1,200,ad1);
        reject(()->r.renewAdvertising(false,(family,url)->{throw new AssertionError("unauthorized network");}));
        reject(()->r.renewAdvertising(true,(family,url)->otherFamily));reject(()->r.renewAdvertising(true,(family,url)->wrongKey));
        ok(bodies.get()==0&&r.current()==onlySecurity);
        ok(r.renewAdvertising(true,(family,url)->{ok(family==SecurityFeedManifest.Family.ADVERTISING&&url.equals(mu));return one;})==SecurityFeedCoordinator.RenewalResult.UPDATED);
        SecurityRulePublication.State both=r.current();
        ok(both.advertisingActive()&&both.downloaded&&both.advertisingManifest.sequence()==1&&both.manifest.sequence()==1);
        ok(both.generation()!=onlySecurity.generation()&&!onlySecurity.blocked("ads.example"));
        ok(both.decision("sub.ads.example")==FilterIndex.Decision.ADVERTISING);
        ok(both.decision("overlap.example")==FilterIndex.Decision.SECURITY);
        ok(both.decision("sec-exception.example")==FilterIndex.Decision.ADVERTISING);
        ok(!both.blocked("ad-exception.example")&&both.blocked("malware.example"));
        ok(bodies.get()==1&&writes.get()==1);
        ok(r.renewAdvertising(true,(family,url)->one)==SecurityFeedCoordinator.RenewalResult.UNCHANGED);
        r.recoverAdvertising();ok(bodies.get()==1&&r.current()==both);
        reject(()->r.replaceBase(Set.of("unsigned.example"),aa,sa,true,writes::incrementAndGet,true,false));
        Path ap=dir.resolve("advertising-feed.bin"),sp=dir.resolve("security-feed.bin");
        byte[] savedAd=Files.readAllBytes(ap),savedSec=Files.readAllBytes(sp);
        Files.write(ap,new byte[]{1,2,3});reject(r::recoverAdvertising);
        reject(()->r.replaceBase(Set.of(),Set.of(),sa,false,writes::incrementAndGet,true,true));
        ok(r.current()==both&&writes.get()==1);Files.write(ap,savedAd);
        // If publication of new ads fails, preserve the effective layers; recover without redownload.
        currentAd.set(ad2);byte[] two=envelope(ak,af,2,300,ad2);
        Files.write(sp,new byte[]{3,2,1});reject(()->r.renewAdvertising(true,(family,url)->two));
        ok(r.current()==both&&bodies.get()==2&&writes.get()==1);Files.write(sp,savedSec);
        ok(r.renewAdvertising(true,(family,url)->two)==SecurityFeedCoordinator.RenewalResult.RECOVERED);
        SecurityRulePublication.State updated=r.current();
        ok(updated.advertisingManifest.sequence()==2&&updated.manifest.sequence()==1&&bodies.get()==2);
        ok(updated.blocked("newads.example")&&!updated.blocked("ads.example")&&updated.blocked("malware.example"));
        ok(updated.decision("sec-exception.example")==FilterIndex.Decision.ADVERTISING&&!updated.blocked("ad-exception.example"));
        ok(both.blocked("ads.example")&&!both.blocked("newads.example"));
        reject(()->r.renewAdvertising(true,(family,url)->one));ok(r.current()==updated&&bodies.get()==2);
        now.set(300);SecurityRulePublication.State expired=r.current();
        ok(expired.advertisingEnabled&&!expired.advertisingActive()&&!expired.downloaded);
        ok(expired.advertisingProtection==SecurityRulePublication.AdvertisingProtection.EXPIRED&&expired.advertisingManifest==null);
        ok(expired.manifest.sequence()==1&&expired.blocked("malware.example")&&!expired.blocked("newads.example"));
        ok(expired.generation()!=updated.generation()&&r.current()==expired);reject(r::recoverAdvertising);
        r.recoverSecurity();ok(r.current().advertisingProtection==SecurityRulePublication.AdvertisingProtection.EXPIRED);
        ok(!r.current().blocked("newads.example")&&r.current().blocked("malware.example"));
        r.refreshSecurity(envelope(sk,sf,2,500,sec));
        ok(r.current().manifest.sequence()==2&&!r.current().advertisingActive()&&!r.current().blocked("newads.example"));
        currentAd.set(ad3);byte[] three=envelope(ak,af,3,600,ad3);
        ok(r.renewAdvertising(true,(family,url)->three)==SecurityFeedCoordinator.RenewalResult.UPDATED);
        ok(r.current().advertisingActive()&&r.current().blocked("thirdads.example")&&r.current().blocked("malware.example"));
        ok(!r.current().blocked("sub.thirdads.example")&&!r.current().blocked("ad-exception.example")&&r.current().blocked("sub.overlap.example"));
        // The raw count includes the exception-excluded exact domain; do not
        // replace it by the smaller packed count when releasing the raw set.
        java.lang.reflect.Field installed=RuleRuntime.class.getDeclaredField("installed");
        installed.setAccessible(true);
        ok(((SecurityRulePublication.Inputs)installed.get(r)).originalExactCount()==2);
        r.setAdvertisingEnabled(false);ok(!r.current().advertisingEnabled&&!r.current().advertisingActive()&&r.current().blocked("malware.example"));
        reject(()->r.renewAdvertising(true,(family,url)->{throw new AssertionError("disabled network");}));
        r.setAdvertisingEnabled(true);ok(r.current().advertisingManifest.sequence()==3&&r.current().blocked("thirdads.example")&&bodies.get()==3);
        ok(((SecurityRulePublication.Inputs)installed.get(r)).originalExactCount()==2);
        r.setSecurityEnabled(false);ok(r.current().protection==SecurityRulePublication.Protection.DISABLED&&r.current().advertisingActive()&&!r.current().blocked("malware.example"));
        r.setSecurityEnabled(true);ok(r.current().blocked("malware.example")&&r.current().blocked("thirdads.example"));
        now.set(500);ok(r.current().protection==SecurityRulePublication.Protection.EXPIRED&&r.current().manifest==null);
        ok(r.current().advertisingActive()&&r.current().blocked("thirdads.example")&&!r.current().blocked("malware.example"));
        r.setSecurityEnabled(false);
        r.setSecurityEnabled(true);
        ok(r.current().protection==SecurityRulePublication.Protection.UNAVAILABLE);
        ok(r.current().manifest==null&&!r.current().blocked("malware.example"));
        ok(r.current().advertisingActive()&&r.current().blocked("thirdads.example"));
        r.refreshSecurity(envelope(sk,sf,3,650,sec));ok(r.current().manifest.sequence()==3&&r.current().advertisingManifest.sequence()==3);
        // A small correction of the clock keeps the filters; an impossible date removes them.
        now.set(499);ok(r.current().advertisingActive()&&r.current().blocked("thirdads.example")&&r.current().blocked("malware.example"));
        now.set(-1);SecurityRulePublication.State rollback=r.current();
        ok(rollback.protection==SecurityRulePublication.Protection.CLOCK_INVALID&&rollback.advertisingProtection==SecurityRulePublication.AdvertisingProtection.CLOCK_INVALID);
        ok(rollback.manifest==null&&rollback.advertisingManifest==null&&!rollback.blocked("thirdads.example")&&!rollback.blocked("malware.example"));
        reject(r::recoverAdvertising);ok(r.current()==rollback);now.set(500);ok(r.current()==rollback);
        r.recoverAdvertising();ok(r.current().advertisingActive()&&r.current().manifest.sequence()==3&&r.current().blocked("malware.example"));
        RuleRuntime reopened=new RuleRuntime(dir,"synthetic",su,sk.getPublic(),now::get,sd,null,"synthetic",au,ak.getPublic(),ad,mu);
        reopened.replaceBase(Set.of(),aa,sa,false,()->{},true,true);
        ok(reopened.current().manifest.sequence()==3&&reopened.current().advertisingManifest.sequence()==3);
        ok(reopened.current().blocked("thirdads.example")&&reopened.current().blocked("malware.example")&&bodies.get()==3);
        ok(!reopened.current().blocked("sub.thirdads.example")&&!reopened.current().blocked("ad-exception.example"));
        now.set(650);ok(reopened.current().advertisingProtection==SecurityRulePublication.AdvertisingProtection.EXPIRED&&reopened.current().protection==SecurityRulePublication.Protection.EXPIRED);
        ok(!reopened.current().advertisingActive()&&reopened.current().index.denyCount()==0);
    }

    public static void main(String[] args)throws Exception {
        for(SecurityRulePublication.Protection protection:SecurityRulePublication.Protection.values()){
            String summary=protection.homeDescription();
            ok(!summary.isBlank());
            ok(summary.startsWith("Liste de sécurité vérifiée : filtrage actif")== (protection==SecurityRulePublication.Protection.ACTIVE));
        }
        RuleRuntime plain=new RuleRuntime();
        SecurityRulePublication.State initial=plain.current();
        ok(!initial.loaded&&!initial.downloaded&&initial.protection==SecurityRulePublication.Protection.NOT_CONFIGURED);
        reject(()->plain.replaceBase(Set.of("ads.example"),Set.of(),false,()->{throw new IOException("write failed");}));
        ok(plain.current()==initial);
        plain.replaceBase(Set.of("ads.example","allowed.example"),Set.of("allowed.example"),true,()->ok(plain.current()==initial));
        SecurityRulePublication.State base=plain.current();
        ok(base.loaded&&base.downloaded&&base.blocked("ads.example")&&!base.blocked("allowed.example"));
        ok(base.generation()!=initial.generation());
        ok(base.protectionText().contains("aucune source approuvée"));
        ok(base.homeProtectionText(true).equals("Non activé : aucune liste de sécurité approuvée."));
        ok(base.homeProtectionText(false).equals(base.homeProtectionText(true)));
        Thread.currentThread().interrupt();
        try{reject(()->plain.replaceBase(Set.of(),Set.of(),true,()->{throw new AssertionError("cancelled write");}));}
        finally{Thread.interrupted();}
        ok(plain.current()==base);
        reject(()->plain.replaceBase(Set.of(),Set.of(),false,()->plain.replaceBase(Set.of(),Set.of(),false,()->{})));
        ok(plain.current()==base);

        Path dir=Files.createTempDirectory("rule-runtime-test");
        try {
            KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);KeyPair k=generator.generateKeyPair();
            String endpoint="https://feed.example/list";
            AtomicLong now=new AtomicLong(100);
            RuleRuntime runtime=new RuleRuntime(dir,"synthetic",endpoint,k.getPublic(),now::get);
            AtomicInteger writes=new AtomicInteger();
            runtime.replaceBase(Set.of("ads.example"),Set.of(),false,writes::incrementAndGet);
            SecurityRulePublication.State fallback=runtime.current();
            ok(fallback.loaded&&!fallback.downloaded&&fallback.blocked("ads.example"));
            ok(fallback.protection==SecurityRulePublication.Protection.UNAVAILABLE);
            ok(writes.get()==1);
            byte[] body="malware.example\nother.example\n".getBytes(StandardCharsets.US_ASCII);
            SecurityFeedCoordinator feed=new SecurityFeedCoordinator(dir,"synthetic",endpoint,k.getPublic(),Set.of(),Set.of(),now::get,(u,m)->body);
            feed.update("synthetic",1,200,body.length,SecurityFeedStoreTest.hash(body),SecurityFeedStoreTest.sign(k,1,200,body));
            runtime.replaceBase(Set.of("ads.example"),Set.of(),true,()->{
                ok(runtime.current()==fallback);writes.incrementAndGet();
            });
            SecurityRulePublication.State active=runtime.current();
            ok(active.loaded&&active.downloaded&&active.protection==SecurityRulePublication.Protection.ACTIVE);
            ok(active.blocked("ads.example")&&active.blocked("malware.example")&&active.blocked("other.example"));
            ok(active.manifest.sequence()==1&&writes.get()==2&&active.generation()!=fallback.generation());
            ok(active.homeProtectionText(true).equals("Liste de sécurité vérifiée : filtrage actif."));
            ok(active.protectionText().equals("Active (liste authentifiée)"));
            ok(active.homeProtectionText(false).contains("non confirmée"));
            ok(!active.homeProtectionText(false).equals(active.homeProtectionText(true)));
            ok(active.homeProtectionText(false).contains("filtrage arrêté ou limité"));
            // Failed persistence must not change a published state or retry the callback.
            reject(()->runtime.replaceBase(Set.of("newads.example"),Set.of(),true,()->{writes.incrementAndGet();throw new IOException("write failed");}));
            ok(runtime.current()==active&&writes.get()==3);
            // Readers keep serving the previous complete state during replacement and I/O.
            CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
            ExecutorService pool=Executors.newSingleThreadExecutor();
            try {
                Future<?> f=pool.submit(()->{runtime.replaceBase(Set.of("newads.example"),Set.of("malware.example"),false,()->{
                    writes.incrementAndGet();entered.countDown();
                    try{if(!release.await(3,TimeUnit.SECONDS))throw new IOException("test timeout");}
                    catch(InterruptedException e){Thread.currentThread().interrupt();throw new InterruptedIOException();}
                });return null;});
                ok(entered.await(3,TimeUnit.SECONDS));ok(runtime.current()==active);
                release.countDown();f.get(3,TimeUnit.SECONDS);
            }finally{release.countDown();pool.shutdownNow();}
            SecurityRulePublication.State next=runtime.current();
            ok(next!=active&&next.manifest.sequence()==1&&next.loaded&&!next.downloaded);
            ok(!next.blocked("ads.example")&&next.blocked("newads.example")&&next.blocked("malware.example")&&next.blocked("other.example"));
            ok(writes.get()==4);
            // A corrupted store while protection is active cannot silently drop the layer.
            Path file=dir.resolve("security-feed.bin");byte[] valid=Files.readAllBytes(file);
            Files.write(file,new byte[]{1,2,3});
            reject(()->runtime.replaceBase(Set.of("third.example"),Set.of(),true,writes::incrementAndGet));
            ok(runtime.current()==next&&writes.get()==4);
            Files.write(file,valid);
            // Expiration during persistence: report failure, never publish the expired candidate.
            reject(()->runtime.replaceBase(Set.of("third.example"),Set.of(),true,()->{writes.incrementAndGet();now.set(200);}));
            SecurityRulePublication.State expired=runtime.current();
            ok(expired.protection==SecurityRulePublication.Protection.EXPIRED&&expired.manifest==null);
            ok(expired.homeProtectionText(true).contains("expirée"));
            ok(expired.homeProtectionText(false).equals(expired.homeProtectionText(true)));
            ok(expired.protectionText().equals("Indisponible : liste expirée"));
            ok(expired.blocked("newads.example")&&!expired.blocked("other.example")&&!expired.blocked("third.example"));
            ok(expired.generation()!=next.generation()&&writes.get()==5);
            runtime.replaceBase(Set.of("third.example"),Set.of(),true,writes::incrementAndGet);
            SecurityRulePublication.State recovered=runtime.current();
            ok(recovered.protection==SecurityRulePublication.Protection.UNAVAILABLE&&recovered.blocked("third.example"));
            ok(!recovered.blocked("newads.example")&&recovered.downloaded&&writes.get()==6);
            // A newer signed list permits recovery; same runtime observes fresh generation.
            now.set(201);
            feed.update("synthetic",2,300,body.length,SecurityFeedStoreTest.hash(body),SecurityFeedStoreTest.sign(k,2,300,body));
            runtime.replaceBase(Set.of("third.example"),Set.of(),true,writes::incrementAndGet);
            ok(runtime.current().manifest.sequence()==2&&runtime.current().blocked("malware.example")&&writes.get()==7);
            // Configured refresh uses the installed baseline and does not rewrite ordinary filters.
            byte[] updated="fresh.example\n".getBytes(StandardCharsets.US_ASCII);
            AtomicInteger downloads=new AtomicInteger();
            RuleRuntime refreshing=new RuleRuntime(dir,"synthetic",endpoint,k.getPublic(),now::get,
                    (u,m)->{downloads.incrementAndGet();return updated;});
            byte[] hash=SecurityFeedStoreTest.hash(updated),sig=SecurityFeedStoreTest.sign(k,3,400,updated);
            reject(()->plain.refreshSecurity("synthetic",3,400,updated.length,hash,sig));
            reject(()->refreshing.refreshSecurity("synthetic",3,400,updated.length,hash,sig));
            ok(downloads.get()==0);
            refreshing.replaceBase(Set.of("ads.example"),Set.of("fresh.example"),true,()->{});
            SecurityRulePublication.State beforeRefresh=refreshing.current();
            byte[] envelope=SecurityManifestWire.encode("synthetic",3,400,updated.length,hash,sig);
            byte[] tampered=SecurityManifestWire.encode("synthetic",4,400,updated.length,hash,sig);
            reject(()->refreshing.refreshSecurity(tampered));
            reject(()->refreshing.refreshSecurity(new byte[]{1,2,3}));
            ok(downloads.get()==0&&refreshing.current()==beforeRefresh);
            refreshing.refreshSecurity(envelope);
            SecurityRulePublication.State afterRefresh=refreshing.current();
            ok(afterRefresh.manifest.sequence()==3&&afterRefresh.generation()!=beforeRefresh.generation());
            ok(afterRefresh.blocked("ads.example")&&afterRefresh.blocked("fresh.example")&&!afterRefresh.blocked("malware.example"));
            reject(()->refreshing.refreshSecurity("synthetic",3,400,updated.length,hash,sig));
            ok(downloads.get()==1&&refreshing.current()==afterRefresh);
            // A newer authenticated disk record can be reconciled without another download.
            reject(plain::recoverSecurity);
            feed.update("synthetic",4,500,body.length,SecurityFeedStoreTest.hash(body),SecurityFeedStoreTest.sign(k,4,500,body));
            refreshing.recoverSecurity();
            SecurityRulePublication.State reconciled=refreshing.current();
            ok(reconciled.manifest.sequence()==4&&reconciled.generation()!=afterRefresh.generation());
            ok(reconciled.blocked("ads.example")&&reconciled.blocked("malware.example")&&!reconciled.blocked("fresh.example"));
            ok(downloads.get()==1);
            reject(()->plain.setSecurityEnabled(false));
            refreshing.setSecurityEnabled(false);
            SecurityRulePublication.State disabled=refreshing.current();
            ok(disabled.protection==SecurityRulePublication.Protection.DISABLED&&disabled.manifest==null);
            ok(disabled.blocked("ads.example")&&!disabled.blocked("malware.example"));
            ok(disabled.generation()!=reconciled.generation());
            refreshing.setSecurityEnabled(false);ok(refreshing.current()==disabled);
            reject(refreshing::recoverSecurity);
            reject(()->refreshing.refreshSecurity(envelope));
            refreshing.replaceBase(Set.of("otherads.example"),Set.of("malware.example"),true,()->{});
            ok(refreshing.current().protection==SecurityRulePublication.Protection.DISABLED);
            ok(refreshing.current().blocked("otherads.example")&&!refreshing.current().blocked("ads.example"));
            byte[] good=Files.readAllBytes(file);
            Files.write(file,new byte[]{1,2,3});
            SecurityRulePublication.State stillDisabled=refreshing.current();
            reject(()->refreshing.setSecurityEnabled(true));ok(refreshing.current()==stillDisabled);
            Files.write(file,good);
            refreshing.setSecurityEnabled(true);
            ok(refreshing.current().protection==SecurityRulePublication.Protection.ACTIVE);
            ok(refreshing.current().blocked("otherads.example")&&refreshing.current().blocked("malware.example")&&refreshing.current().blocked("other.example"));
            refreshing.replaceBase(Set.of("ads.example"),Set.of("fresh.example"),true,()->{});
            reconciled=refreshing.current();
            byte[] saved=Files.readAllBytes(file);
            Files.write(file,new byte[]{1,2,3});
            reject(refreshing::recoverSecurity);
            ok(refreshing.current()==reconciled);
            Files.write(file,saved);
            Thread.currentThread().interrupt();
            try{reject(refreshing::recoverSecurity);}finally{Thread.interrupted();}
            ok(refreshing.current()==reconciled);
            reject(()->refreshing.replaceBase(Set.of("new.example"),Set.of(),false,()->{throw new IOException("failure");}));
            reject(()->refreshing.refreshSecurity("synthetic",4,400,updated.length,hash,SecurityFeedStoreTest.sign(k,4,400,updated)));
            ok(downloads.get()==1&&refreshing.current()==reconciled);
            reject(refreshing::recoverSecurity);
            // A failed preparation before persistence must not strand the last complete generation.
            RuleRuntime rollback=new RuleRuntime(dir,"synthetic",endpoint,k.getPublic(),now::get,
                    (u,m)->{throw new AssertionError("unexpected network");});
            rollback.replaceBase(Set.of("ads.example"),Set.of("malware.example"),true,()->{});
            SecurityRulePublication.State beforePreparationFailure=rollback.current();
            Files.write(file,new byte[]{1,2,3});
            AtomicInteger attempted=new AtomicInteger();
            reject(()->rollback.replaceBase(Set.of("new.example"),Set.of(),false,attempted::incrementAndGet));
            ok(attempted.get()==0&&rollback.current()==beforePreparationFailure);
            Files.write(file,saved);
            rollback.setSecurityEnabled(false);
            ok(rollback.current().protection==SecurityRulePublication.Protection.DISABLED);
            ok(rollback.current().blocked("ads.example")&&!rollback.current().blocked("new.example"));
            rollback.setSecurityEnabled(true);
            ok(rollback.current().protection==SecurityRulePublication.Protection.ACTIVE);
            ok(rollback.current().blocked("malware.example"));
            // Ambiguous persistence is different: refuse switches until a new full baseline.
            reject(()->rollback.replaceBase(Set.of("new.example"),Set.of(),false,()->{throw new IOException("ambiguous write");}));
            reject(()->rollback.setSecurityEnabled(false));
            reject(()->rollback.setAdvertisingEnabled(false));
            // A second preparation failure must not undo the ambiguity guard.
            Files.write(file,new byte[]{1,2,3});
            AtomicInteger secondAttempt=new AtomicInteger();
            reject(()->rollback.replaceBase(Set.of("latest.example"),Set.of(),false,secondAttempt::incrementAndGet));
            ok(secondAttempt.get()==0);
            Files.write(file,saved);
            reject(()->rollback.setSecurityEnabled(false));
            reject(()->rollback.setAdvertisingEnabled(false));
            reject(rollback::recoverSecurity);
            rollback.replaceBase(Set.of("new.example"),Set.of(),false,()->{});
            rollback.setAdvertisingEnabled(false);
            ok(!rollback.current().advertisingEnabled&&!rollback.current().blocked("new.example"));
            // A concurrent toggle must use the just-published inputs, not the previous index.
            CountDownLatch persisting=new CountDownLatch(1),finishWrite=new CountDownLatch(1),toggleStarted=new CountDownLatch(1);
            ExecutorService writers=Executors.newFixedThreadPool(2);
            try {
                Future<?> replacement=writers.submit(()->{
                    rollback.replaceBase(Set.of("latest.example"),Set.of("other.example"),true,()->{
                        persisting.countDown();
                        try{if(!finishWrite.await(5,TimeUnit.SECONDS))throw new IOException("test timeout");}
                        catch(InterruptedException e){Thread.currentThread().interrupt();throw new InterruptedIOException();}
                    });return null;
                });
                ok(persisting.await(5,TimeUnit.SECONDS));
                Future<?> toggle=writers.submit(()->{toggleStarted.countDown();rollback.setAdvertisingEnabled(true);return null;});
                ok(toggleStarted.await(5,TimeUnit.SECONDS));
                ok(!toggle.isDone()&&!rollback.current().advertisingEnabled);
                finishWrite.countDown();replacement.get(5,TimeUnit.SECONDS);toggle.get(5,TimeUnit.SECONDS);
                ok(rollback.current().advertisingEnabled&&rollback.current().downloaded);
                ok(rollback.current().blocked("latest.example")&&!rollback.current().blocked("new.example"));
                ok(rollback.current().blocked("other.example")&&rollback.current().blocked("malware.example"));
            }finally{finishWrite.countDown();writers.shutdownNow();}
            // Initialization seam for the next Android integration; does not persist preferences.
            reject(()->plain.initializeAdvertisingChoice(false));
            RuleRuntime startup=new RuleRuntime(dir,"synthetic",endpoint,k.getPublic(),now::get);
            startup.initializeAdvertisingChoice(false);
            startup.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
            ok(!startup.current().advertisingEnabled&&startup.current().blocked("malware.example")&&!startup.current().blocked("ads.example"));
            reject(()->startup.initializeAdvertisingChoice(true));
            RuleRuntime startupNeither=new RuleRuntime(dir,"synthetic",endpoint,k.getPublic(),now::get);
            startupNeither.initializeAdvertisingChoice(false);startupNeither.initializeSecurityChoice(false);
            startupNeither.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
            ok(!startupNeither.current().advertisingEnabled&&startupNeither.current().protection==SecurityRulePublication.Protection.DISABLED);
            ok(!startupNeither.current().blocked("ads.example")&&!startupNeither.current().blocked("malware.example"));
            // Independent switches: one immutable generation for the entire effective index.
            RuleRuntime layers=new RuleRuntime(dir,"synthetic",endpoint,k.getPublic(),now::get,
                    (u,m)->{throw new AssertionError("local switch attempted network");});
            layers.replaceBase(Set.of("ads.example","other.example","allowed.example","a.com"),Set.of("malware.example","allowed.example"),true,()->{});
            SecurityRulePublication.State both=layers.current();
            ok(both.advertisingEnabled&&both.protection==SecurityRulePublication.Protection.ACTIVE);
            ok(both.blocked("ads.example")&&both.blocked("sub.other.example")&&both.blocked("malware.example")&&!both.blocked("allowed.example"));
            reject(()->plain.setAdvertisingEnabled(false));
            layers.setAdvertisingEnabled(false);
            SecurityRulePublication.State securityOnly=layers.current();
            ok(!securityOnly.advertisingEnabled&&securityOnly.protection==SecurityRulePublication.Protection.ACTIVE);
            ok(!securityOnly.blocked("ads.example")&&securityOnly.blocked("sub.other.example")&&securityOnly.blocked("malware.example"));
            ok(securityOnly.generation()!=both.generation()&&securityOnly.downloaded);
            layers.setAdvertisingEnabled(false);ok(layers.current()==securityOnly);
            // Exercise the real resolver against the published layer state, not synthetic tokens.
            byte[] query=NetworkTest.query();
            AtomicInteger upstreamCalls=new AtomicInteger();
            NetworkDiagnostics layerStats=new NetworkDiagnostics();
            Resolver layerResolver=new Resolver(q->{upstreamCalls.incrementAndGet();return NetworkTest.answer(q,30);},now::get,()->layers.current().generation());
            for(int i=0;i<2;i++)ok((DnsPolicy.resolveCurrent(query,layers::current,layerResolver,layerStats,0,now::get)[3]&15)==0);
            ok(upstreamCalls.get()==1);
            layers.setAdvertisingEnabled(true);
            ok((DnsPolicy.resolveCurrent(query,layers::current,layerResolver,layerStats,0,now::get)[3]&15)==3);
            ok(upstreamCalls.get()==1);
            layers.setAdvertisingEnabled(false);
            ok((DnsPolicy.resolveCurrent(query,layers::current,layerResolver,layerStats,0,now::get)[3]&15)==0);
            ok(upstreamCalls.get()==2);
            securityOnly=layers.current();
            layers.setSecurityEnabled(false);
            SecurityRulePublication.State neither=layers.current();
            ok(!neither.advertisingEnabled&&neither.protection==SecurityRulePublication.Protection.DISABLED);
            ok(!neither.blocked("ads.example")&&!neither.blocked("other.example")&&neither.generation()!=securityOnly.generation());
            layers.setAdvertisingEnabled(true);
            SecurityRulePublication.State adsOnly=layers.current();
            ok(adsOnly.advertisingEnabled&&adsOnly.protection==SecurityRulePublication.Protection.DISABLED);
            ok(adsOnly.blocked("ads.example")&&adsOnly.blocked("other.example")&&!adsOnly.blocked("malware.example")&&!adsOnly.blocked("allowed.example"));
            layers.setSecurityEnabled(true);
            ok(layers.current().advertisingEnabled&&layers.current().protection==SecurityRulePublication.Protection.ACTIVE);
            ok(layers.current().generation()!=both.generation());
            // Corrupt disk with an active signed list: reject toggle and keep both layers usable.
            SecurityRulePublication.State beforeFailure=layers.current();
            Files.write(file,new byte[]{1,2,3});
            reject(()->layers.setAdvertisingEnabled(false));
            ok(layers.current()==beforeFailure);
            Files.write(file,saved);
            layers.setAdvertisingEnabled(false);
            ok(!layers.current().advertisingEnabled&&layers.current().blocked("other.example"));
            SecurityRulePublication.State beforeRecovery=layers.current();
            layers.recoverSecurity();
            ok(!layers.current().advertisingEnabled&&layers.current().blocked("other.example")&&layers.current().generation()!=beforeRecovery.generation());
            // Ordinary filter update while disabled must not reactivate it or forget the new list.
            layers.replaceBase(Set.of("newads.example"),Set.of("other.example"),false,()->{});
            ok(!layers.current().advertisingEnabled&&!layers.current().blocked("newads.example")&&layers.current().blocked("other.example")&&layers.current().blocked("malware.example"));
            layers.setAdvertisingEnabled(true);
            ok(layers.current().blocked("newads.example")&&!layers.current().blocked("ads.example")&&layers.current().blocked("other.example"));
            layers.setAdvertisingEnabled(false);
            Thread.currentThread().interrupt();
            try{reject(()->layers.setAdvertisingEnabled(true));}finally{Thread.interrupted();}
            ok(!layers.current().advertisingEnabled);
            // Confirmed opt-out is an atomic replacement, never an implicit fallback.
            SecurityRulePublication.State prior=layers.current();
            reject(()->layers.replaceBase(Set.of("optout.example"),Set.of(),false,()->{
                ok(layers.current()==prior);throw new IOException("ambiguous write");
            },false,true));
            ok(layers.current()==prior);
            reject(()->layers.setSecurityEnabled(false));
            reject(()->layers.setAdvertisingEnabled(true));
            layers.replaceBase(Set.of("optout.example"),Set.of("malware.example"),true,()->ok(layers.current()==prior),false,true);
            ok(layers.current().protection==SecurityRulePublication.Protection.DISABLED&&layers.current().advertisingEnabled);
            ok(layers.current().blocked("optout.example")&&!layers.current().blocked("malware.example"));
            ok(layers.current().generation()!=prior.generation());
            layers.replaceBase(Set.of("newads.example"),Set.of("other.example"),false,()->{},true,false);
            ok(layers.current().protection==SecurityRulePublication.Protection.ACTIVE&&!layers.current().advertisingEnabled);
            ok(!layers.current().blocked("newads.example")&&layers.current().blocked("malware.example"));
            // Explicit security exceptions belong to the same authenticated generation and
            // never turn an advertising deny into an allow. Default public exceptions do not migrate.
            Set<String> explicit=new java.util.HashSet<>(Set.of("malware.example","other.example"));
            layers.replaceBase(Set.of("other.example","ads.example"),Set.of("ads.example"),explicit,true,()->{},true,true);
            explicit.clear();
            ok(layers.current().index.decision("malware.example")==FilterIndex.Decision.ALLOW);
            ok(layers.current().index.decision("sub.other.example")==FilterIndex.Decision.ADVERTISING);
            ok(layers.current().index.decision("ads.example")==FilterIndex.Decision.ALLOW);
            layers.setAdvertisingEnabled(false);
            ok(!layers.current().blocked("other.example")&&!layers.current().blocked("malware.example"));
            layers.recoverSecurity();
            ok(!layers.current().blocked("other.example")&&!layers.current().blocked("malware.example"));
            layers.setSecurityEnabled(false);layers.setSecurityEnabled(true);
            ok(!layers.current().blocked("other.example")&&!layers.current().blocked("malware.example"));
            layers.setAdvertisingEnabled(true);
            ok(layers.current().index.decision("other.example")==FilterIndex.Decision.ADVERTISING);
            // Return to the ordinary no-security-exception baseline before testing expiry.
            layers.replaceBase(Set.of("newads.example"),Set.of("other.example"),false,()->{},true,false);
            ok(layers.current().index.decision("other.example")==FilterIndex.Decision.SECURITY);
            // Expiry must not turn the advertising layer back on.
            now.set(500);
            SecurityRulePublication.State noFreshSecurity=layers.current();
            ok(noFreshSecurity.protection==SecurityRulePublication.Protection.EXPIRED&&!noFreshSecurity.advertisingEnabled);
            ok(!noFreshSecurity.blocked("newads.example")&&!noFreshSecurity.blocked("malware.example"));
            layers.setAdvertisingEnabled(true);
            ok(layers.current().advertisingEnabled&&layers.current().blocked("newads.example")&&layers.current().manifest==null);
            signedAdvertising(dir.resolve("signed-both"),k,generator.generateKeyPair());
            System.out.println("RuleRuntime: "+checks+" assertions OK");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(dir)){
            for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);
        }}
    }
}
