package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.*;

/** Synthetic anchors/feeds only. No HTTP, production secrets or Android state. */
public final class SignedFeedBootstrapTest {
    private static final SecurityFeedManifest.Family S=SecurityFeedManifest.Family.SECURITY,A=SecurityFeedManifest.Family.ADVERTISING;
    private static final String SB="https://feed.example/security.txt",SM="https://feed.example/security.manifest",
            AB="https://feed.example/advertising.txt",AM="https://feed.example/advertising.manifest";
    private static final byte[] SEC="malware.example\n".getBytes(StandardCharsets.US_ASCII),
            ADS="ads.example\n".getBytes(StandardCharsets.US_ASCII),ADS2="newads.example\n".getBytes(StandardCharsets.US_ASCII);
    private static int checks;
    interface Attempt{void run()throws Exception;}
    static void ok(boolean b){if(!b)throw new AssertionError("signed bootstrap "+(checks+1));checks++;}
    private static byte[] flipped(byte[] b){byte[] c=b.clone();c[c.length/2]^=1;return c;}
    static void reject(Attempt a)throws Exception{try{a.run();throw new AssertionError("unexpected acceptance");}catch(IOException expected){ok(true);}}
    static String hash(byte[] bytes)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));}
    static byte[] envelope(KeyPair key,SecurityFeedManifest.Family family,String source,long seq,long expiry,byte[] body)throws Exception{
        byte[] digest=MessageDigest.getInstance("SHA-256").digest(body);
        Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());
        signer.update(SecurityFeedManifest.canonical(family,source,seq,expiry,body.length,digest));
        return SecurityManifestWire.encode(family,source,seq,expiry,body.length,digest,signer.sign());
    }
    static ExperimentalFeedBootstrap.Assets assets(Map<String,byte[]> entries){return name->{
        byte[] value=entries.get(name);if(value==null)throw new FileNotFoundException(name);return new ByteArrayInputStream(value);
    };}
    static SignedFeedBootstrap.Profile profile(String source,String body,String manifest,String pin){return new SignedFeedBootstrap.Profile(source,body,manifest,pin);}
    static SignedFeedBootstrap.Configuration config(SignedFeedBootstrap.Profile s,SignedFeedBootstrap.Profile a){return new SignedFeedBootstrap.Configuration(s,a);}
    static void load(RuleRuntime r,boolean security,boolean ads)throws IOException{
        r.replaceBase(Set.of(),Set.of("safe.ads.example"),Set.of("safe.malware.example"),false,()->{},security,ads);
    }
    public static void main(String[] args)throws Exception{
        ok(!SignedFeedBootstrap.configured()&&SignedFeedBootstrap.APPROVED==null);
        Path root=Files.createTempDirectory("signed-feed-bootstrap-");
        try{
            AtomicLong now=new AtomicLong(100);
            KeyPairGenerator gen=KeyPairGenerator.getInstance("RSA");gen.initialize(2048);
            KeyPair sk=gen.generateKeyPair(),ak=gen.generateKeyPair();
            byte[] sd=sk.getPublic().getEncoded(),ad=ak.getPublic().getEncoded();
            String sp=hash(sd),ap=hash(ad);
            var s=profile("test-security",SB,SM,sp);var a=profile("test-advertising",AB,AM,ap);
            var cfg=config(s,a);
            Map<String,byte[]> data=new HashMap<>();
            data.put("signed-security-public.der",sd);data.put("signed-advertising-public.der",ad);
            data.put("signed-security-domains.txt",SEC);data.put("signed-advertising-domains.txt",ADS);
            data.put("signed-security-manifest.txt",envelope(sk,S,s.source,1,400,SEC));
            data.put("signed-advertising-manifest.txt",envelope(ak,A,a.source,1,300,ADS));
            AtomicInteger network=new AtomicInteger();
            SignedFeedBootstrap.BodyTransport transport=(configured,requested,m)->{
                ok(configured.equals(requested)&&m.family()==A&&configured.equals(AB));network.incrementAndGet();
                // The actual HTTP body validation against the authenticated declaration.
                return SecurityFeedTransport.receive(new SecurityFeedTransportTest.Fake(ADS2),m,new Net.Budget(1000));
            };
            Path dir=root.resolve(SignedFeedBootstrap.DIRECTORY);
            var r=SignedFeedBootstrap.create(dir,assets(data),now::get,true,true,cfg,transport);
            ok(network.get()==0&&r.usesSignedAdvertising()&&r.hasRenewalEndpoint(S)&&r.hasRenewalEndpoint(A));
            ok(!r.current().loaded);
            load(r,true,true);
            ok(r.current().loaded&&r.current().advertisingActive()&&r.current().manifest.sequence()==1&&r.current().advertisingManifest.sequence()==1);
            ok(r.current().blocked("malware.example")&&r.current().blocked("ads.example"));
            ok(!r.current().blocked("safe.malware.example")&&!r.current().blocked("safe.ads.example"));
            ok(!r.current().blocked("unrelated.example"));
            reject(()->r.replaceBase(Set.of("unsigned.example"),Set.of(),false,()->{}));
            ok(!r.current().blocked("unsigned.example"));
            reject(()->r.downloadConfiguredManifest(A,SM));reject(()->r.downloadConfiguredManifest(S,AM));
            ok(network.get()==0);
            byte[] a2=envelope(ak,A,a.source,2,350,ADS2);
            var state=r.current();
            ok(r.renewAdvertising(true,(family,url)->{
                ok(family==A&&url.equals(AM));return SecurityFeedTransport.receiveManifest(family,new SecurityFeedTransportTest.Fake(a2),new Net.Budget(1000));
            })==SecurityFeedCoordinator.RenewalResult.UPDATED);
            ok(network.get()==1&&r.current().advertisingManifest.sequence()==2&&r.current().manifest.sequence()==1);
            ok(r.current().blocked("newads.example")&&!r.current().blocked("ads.example")&&r.current().blocked("malware.example"));
            ok(state.blocked("ads.example")&&!state.blocked("newads.example"));
            reject(()->r.renewAdvertising(true,(family,url)->data.get("signed-advertising-manifest.txt")));
            ok(network.get()==1);
            // Restart must not read the initial seed if a record exists, even after expiry.
            var keysOnly=(ExperimentalFeedBootstrap.Assets) name->{
                ok(name.endsWith("-public.der"));return assets(data).open(name);
            };
            var again=SignedFeedBootstrap.create(dir,keysOnly,now::get,true,true,cfg,transport);
            load(again,true,true);
            ok(again.current().advertisingManifest.sequence()==2&&again.current().blocked("newads.example"));
            now.set(350);var expired=SignedFeedBootstrap.create(dir,keysOnly,now::get,true,true,cfg,transport);
            load(expired,true,true);
            ok(expired.current().manifest.sequence()==1&&expired.current().advertisingManifest==null&&!expired.current().advertisingActive());
            ok(expired.current().blocked("malware.example")&&!expired.current().blocked("newads.example"));
            ok(new SecurityFeedStore(dir,a.source,ak.getPublic(),A).floor()==2);
            now.set(100);
            // Disabled choices survive initialization and no network is used.
            for(boolean security:new boolean[]{false,true})for(boolean ads:new boolean[]{false,true}){
                var choice=SignedFeedBootstrap.create(dir,keysOnly,now::get,security,ads,cfg,transport);
                choice.replaceBase(Set.of(),Set.of(),false,()->{});
                ok(choice.current().blocked("malware.example")==security&&choice.current().blocked("newads.example")==ads);
                ok(choice.current().advertisingEnabled==ads);
            }
            // Fresh install with a missing or invalid seed: only the affected family is absent.
            for(String variant:new String[]{"missing","wrong-family","wrong-body","expired","wrong-key"}){
                Map<String,byte[]> bad=new HashMap<>(data);
                switch(variant){
                    case "missing":bad.remove("signed-advertising-manifest.txt");break;
                    case "wrong-family":bad.put("signed-advertising-manifest.txt",data.get("signed-security-manifest.txt"));break;
                    case "wrong-body":bad.put("signed-advertising-domains.txt",ADS2);break;
                    case "expired":bad.put("signed-advertising-manifest.txt",envelope(ak,A,a.source,1,100,ADS));break;
                    case "wrong-key":bad.put("signed-advertising-manifest.txt",envelope(sk,A,a.source,1,300,ADS));break;
                }
                Path candidate=root.resolve(variant);
                var one=SignedFeedBootstrap.create(candidate,assets(bad),now::get,true,true,cfg,transport);
                load(one,true,true);
                ok(one.current().blocked("malware.example")&&!one.current().blocked("ads.example")&&!one.current().advertisingActive());
                ok(!Files.exists(candidate.resolve("advertising-feed.bin")));
            }
            Map<String,byte[]> missingSec=new HashMap<>(data);missingSec.remove("signed-security-domains.txt");
            var onlyAds=SignedFeedBootstrap.create(root.resolve("missing-security"),assets(missingSec),now::get,true,true,cfg,transport);
            load(onlyAds,true,true);ok(onlyAds.current().blocked("ads.example")&&!onlyAds.current().blocked("malware.example"));
            // Ads-only trust configuration: no local Security key, seed or endpoint.
            var adsAssets=(ExperimentalFeedBootstrap.Assets) name->{
                ok(name.startsWith("signed-advertising-"));return assets(data).open(name);
            };
            var adsOnly=SignedFeedBootstrap.create(root.resolve("ads-only"),adsAssets,now::get,true,true,config(null,a),transport);
            load(adsOnly,true,true);
            ok(adsOnly.current().advertisingActive()&&adsOnly.current().manifest==null);
            ok(adsOnly.current().protection==SecurityRulePublication.Protection.NOT_CONFIGURED);
            ok(!adsOnly.hasRenewalEndpoint(S)&&adsOnly.hasRenewalEndpoint(A));
            ok(adsOnly.current().blocked("ads.example")&&!adsOnly.current().blocked("malware.example"));
            adsOnly.setSecurityEnabled(false);adsOnly.setSecurityEnabled(true);
            ok(adsOnly.current().advertisingActive()&&adsOnly.current().protection==SecurityRulePublication.Protection.NOT_CONFIGURED);
            adsOnly.setAdvertisingEnabled(false);ok(!adsOnly.current().blocked("ads.example"));
            adsOnly.setAdvertisingEnabled(true);ok(adsOnly.current().blocked("ads.example"));
            reject(()->adsOnly.recoverSecurity());
            reject(()->adsOnly.replaceBase(Set.of("unsigned.example"),Set.of(),false,()->{}));
            // Full delegated bootstrap, seed, renewal, active index and restart.
            KeyPair authority=gen.generateKeyPair();
            byte[] rootPin=MessageDigest.getInstance("SHA-256").digest(authority.getPublic().getEncoded());
            byte[] message=DelegatedFeedTrust.canonical(A,a.source,ak.getPublic(),1,0,100,500);
            Signature signer=Signature.getInstance("SHA256withRSA");
            signer.initSign(authority.getPrivate());signer.update(message);
            byte[] delegationSignature=signer.sign();
            byte[] checkpoint=MessageDigest.getInstance("SHA-256").digest(message);
            Map<String,byte[]> delegationAssets=new HashMap<>(data);
            delegationAssets.put("signed-root-public.der",authority.getPublic().getEncoded());
            delegationAssets.put("signed-advertising-delegation.txt",message);
            delegationAssets.put("signed-advertising-delegation.sig",delegationSignature);
            var delegatedProfile=SignedFeedBootstrap.delegatedProfile(assets(delegationAssets),a,A,rootPin,checkpoint,100);
            var delegation=delegatedProfile.delegation;
            reject(()->SignedFeedBootstrap.delegatedProfile(assets(delegationAssets),a,A,new byte[32],checkpoint,100));
            reject(()->SignedFeedBootstrap.delegatedProfile(assets(delegationAssets),a,A,rootPin,new byte[32],100));
            reject(()->SignedFeedBootstrap.delegatedProfile(assets(delegationAssets),a,A,rootPin,checkpoint,500));
            byte[] tampered=message.clone();tampered[0]^=1;
            delegationAssets.put("signed-advertising-delegation.txt",tampered);
            reject(()->SignedFeedBootstrap.delegatedProfile(assets(delegationAssets),a,A,rootPin,checkpoint,100));
            delegationAssets.put("signed-advertising-delegation.txt",message);
            var delegatedConfig=config(null,delegatedProfile);
            Path delegatedDir=root.resolve("delegated");
            int beforeNetwork=network.get();
            var delegated=SignedFeedBootstrap.create(delegatedDir,assets(data),now::get,true,true,delegatedConfig,transport);
            load(delegated,true,true);
            ok(delegated.current().blocked("ads.example")&&delegated.current().advertisingManifest.sequence()==1);
            ok(delegated.renewAdvertising(true,(family,url)->a2)==SecurityFeedCoordinator.RenewalResult.UPDATED);
            ok(delegated.current().blocked("newads.example")&&network.get()==beforeNetwork+1);
            byte[] outsideDelegation=envelope(ak,A,a.source,3,501,ADS2);
            reject(()->delegated.renewAdvertising(true,(family,url)->outsideDelegation));
            ok(network.get()==beforeNetwork+1&&delegated.current().advertisingManifest.sequence()==2);
            var restartedDelegated=SignedFeedBootstrap.create(delegatedDir,keysOnly,now::get,true,true,delegatedConfig,transport);
            load(restartedDelegated,true,true);
            ok(restartedDelegated.current().blocked("newads.example"));
            now.set(500);ok(!restartedDelegated.current().advertisingActive());
            now.set(100);
            var mismatched=new SignedFeedBootstrap.Profile("other-source",AB,AM,ap,delegation);
            reject(()->SignedFeedBootstrap.create(root.resolve("wrong-delegation"),assets(data),now::get,true,true,config(null,mismatched),transport));
            // Regression: Ads publication must retain its own 30-day window,
            // not the 7-day Security default. Exercise fresh signed seed and restart.
            final long day=86400000L;
            for(long duration:new long[]{7*day,14*day,30*day,30*day+1,0}){
                Map<String,byte[]> timed=new HashMap<>(data);
                long expires=now.get()+duration;
                timed.put("signed-advertising-manifest.txt",envelope(ak,A,a.source,1,expires,ADS));
                Path candidate=root.resolve("ads-validity-"+duration);
                var fresh=SignedFeedBootstrap.create(candidate,assets(timed),now::get,true,true,config(null,a),transport);
                load(fresh,true,true);
                boolean expected=duration>0&&duration<=30*day;
                ok(fresh.current().advertisingActive()==expected);
                ok(fresh.current().blocked("ads.example")==expected);
                var restarted=SignedFeedBootstrap.create(candidate,assets(timed),now::get,true,true,config(null,a),transport);
                load(restarted,true,true);
                ok(restarted.current().advertisingActive()==expected);
                if(expected){
                    restarted.setAdvertisingEnabled(false);
                    ok(!restarted.current().blocked("ads.example"));
                    restarted.setAdvertisingEnabled(true);
                    ok(restarted.current().blocked("ads.example"));
                }
            }
            // Exercise the same signed exact-rule grammar as the autonomous preview,
            // at measured corpus size and the declared capacity boundary.
            for(int count:new int[]{6540,25000,50000,100000,100001}){
                StringBuilder scoped=new StringBuilder("pepouz:ads:scope:v1\n");
                for(int i=0;i<count;i++)scoped.append("e:scale-").append(i).append(".invalid\n");
                byte[] body=scoped.toString().getBytes(StandardCharsets.US_ASCII);
                Map<String,byte[]> scaled=new HashMap<>(data);
                scaled.put("signed-advertising-domains.txt",body);
                scaled.put("signed-advertising-manifest.txt",envelope(ak,A,a.source,1,now.get()+14*day,body));
                Path candidate=root.resolve("ads-scale-"+count);
                long started=System.nanoTime();
                var fresh=SignedFeedBootstrap.create(candidate,assets(scaled),now::get,true,true,config(null,a),transport);
                load(fresh,true,true);
                boolean expected=count<=100000;
                ok(fresh.current().advertisingActive()==expected);
                ok(fresh.current().blocked("scale-0.invalid")==expected);
                ok(fresh.current().blocked("scale-"+(count-1)+".invalid")==expected);
                ok(!fresh.current().blocked("scale-"+count+".invalid"));
                ok(!fresh.current().blocked("child.scale-0.invalid"));
                var restarted=SignedFeedBootstrap.create(candidate,assets(scaled),now::get,true,true,config(null,a),transport);
                load(restarted,true,true);
                ok(restarted.current().advertisingActive()==expected);
                ok(restarted.current().blocked("scale-"+(count-1)+".invalid")==expected);
                System.out.println("Ads signed scale rules="+count+" accepted="+expected+" hostElapsedMs="+((System.nanoTime()-started)/1000000));
            }
            // A damaged record heals from the signed seed; a sound one, even expired, always keeps its rollback floor.
            Path stored=dir.resolve("advertising-feed.bin");byte[] original=Files.readAllBytes(stored);
            for(byte[] damaged:new byte[][]{{1,2,3},{},Arrays.copyOf(original,original.length-1),flipped(original)}){
                Files.write(stored,damaged);
                var healed=SignedFeedBootstrap.create(dir,assets(data),now::get,true,true,cfg,transport);
                load(healed,true,true);ok(healed.current().advertisingActive()&&healed.current().blocked("malware.example"));
                ok(healed.current().advertisingManifest.sequence()==1);
                ok(Arrays.equals(Files.readAllBytes(dir.resolve("advertising-damaged.bin")),damaged));
            }
            // An expired seed cannot replace it, but the next signed renewal can.
            Files.write(stored,new byte[]{1,2,3});long before=now.get();now.set(301);
            var late=SignedFeedBootstrap.create(dir,assets(data),now::get,false,true,cfg,transport);
            load(late,false,true);ok(!late.current().advertisingActive()&&!Files.exists(stored));
            byte[] fresh=envelope(ak,A,a.source,2,350,ADS2);
            ok(late.renewAdvertising(true,(family,url)->fresh)==SecurityFeedCoordinator.RenewalResult.UPDATED&&late.current().advertisingActive());
            now.set(before);Files.write(stored,original);
            ok(!new SecurityFeedStore(dir,a.source,ak.getPublic(),A).setAsideDamaged()&&Arrays.equals(Files.readAllBytes(stored),original));
            // Config errors never create stores or read seed data, and cannot choose a fallback.
            Path rejected=root.resolve("rejected");
            for(var bad:new SignedFeedBootstrap.Configuration[]{null,config(null,null),config(s,null),
                    config(profile("Bad Source",SB,SM,sp),a),config(profile(s.source,SB,SM,"0".repeat(63)),a),
                    config(profile(s.source,"http://feed.example/security.txt",SM,sp),a),
                    config(profile(s.source,SB,SB,sp),a),config(s,profile(a.source,"https://FEED.example:443/security.txt",AM,ap)),
                    config(s,profile(a.source,"https://feed.example/a%2ftxt",AM,ap)),
                    config(s,profile(a.source,AB,"https://feed.example/a?x=1",ap))}){
                reject(()->SignedFeedBootstrap.create(rejected,name->{throw new AssertionError("unexpected asset read");},now::get,true,true,bad,transport));
                ok(!Files.exists(rejected));
            }
            reject(()->SignedFeedBootstrap.create(rejected,assets(data),now::get,true,true,config(s,profile(a.source,AB,AM,"0".repeat(64))),transport));
            ok(!Files.exists(rejected));
            Map<String,byte[]> same=new HashMap<>(data);same.put("signed-advertising-public.der",sd);
            reject(()->SignedFeedBootstrap.create(rejected,assets(same),now::get,true,true,config(s,profile(a.source,AB,AM,sp)),transport));
            ok(!Files.exists(rejected));
            byte[] garbage=Arrays.copyOf(ad,ad.length+1);Map<String,byte[]> malformed=new HashMap<>(data);malformed.put("signed-advertising-public.der",garbage);
            var garbageCfg=config(s,profile(a.source,AB,AM,hash(garbage)));
            reject(()->SignedFeedBootstrap.create(rejected,assets(malformed),now::get,true,true,garbageCfg,transport));
            ok(!Files.exists(rejected));
            Thread.currentThread().interrupt();try{
                reject(()->SignedFeedBootstrap.create(rejected,name->{throw new AssertionError("unexpected read");},now::get,true,true,cfg,transport));
                ok(Thread.currentThread().isInterrupted());
            }finally{Thread.interrupted();}
            ok(!Files.exists(rejected)&&network.get()==beforeNetwork+2); // the second one is the healing renewal above
            System.out.println("SignedFeedBootstrap: "+checks+" assertions OK");
        }finally{try(var files=Files.walk(root)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    }
}
