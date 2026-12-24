package fr.pepouz.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** Root-signed mandates received after installation, with real RSA signatures and
 * the actual bootstrap, coordinator, store and runtime. No network. */
public final class AdsMandateRenewalTest {
    private static final long NOW=1800000000000L,DAY=86400000L;
    private static final SecurityFeedManifest.Family ADS=SecurityFeedManifest.Family.ADVERTISING;
    private static final String BODY="https://example.invalid/body",MANIFEST="https://example.invalid/manifest",MANDATE="https://example.invalid/mandate";
    interface Checked{void run()throws Exception;}
    static void reject(Checked c)throws Exception{try{c.run();}catch(IOException expected){return;}throw new AssertionError("Invalid mandate accepted");}
    static void ok(boolean value){if(!value)throw new AssertionError();}
    static KeyPair pair()throws Exception{var g=KeyPairGenerator.getInstance("RSA");g.initialize(2048);return g.generateKeyPair();}
    static byte[] hash(byte[] b)throws Exception{return MessageDigest.getInstance("SHA-256").digest(b);}
    static byte[] sign(KeyPair k,byte[] b)throws Exception{var s=Signature.getInstance("SHA256withRSA");s.initSign(k.getPrivate());s.update(b);return s.sign();}
    static String hex(byte[] b){return HexFormat.of().formatHex(b);}
    static byte[] ascii(String s){return s.getBytes(StandardCharsets.US_ASCII);}
    static byte[] join(byte[] message,byte[] signature){return ascii(new String(message,StandardCharsets.US_ASCII)+hex(signature)+"\n");}

    final KeyPair root=pair(),delegate=pair(),direct=pair();
    final Map<String,byte[]> assets=new HashMap<>();
    long now=NOW;
    byte[] hostedBody,hostedManifest,hostedMandate;
    int mandateRequests,bodyRequests;
    AdsMandateRenewalTest()throws Exception{}

    byte[] scope(KeyPair key,long epoch,long floor,long issued,long expires,byte[] body,long max)throws Exception{
        return DelegatedFeedTrust.canonicalV2(ADS,"adaway",key.getPublic(),epoch,floor,issued,expires,hash(body),floor+1,max);
    }
    byte[] mandate(KeyPair signer,KeyPair key,long epoch,long floor,long issued,long expires,byte[] body,long max)throws Exception{
        byte[] m=scope(key,epoch,floor,issued,expires,body,max);return join(m,sign(signer,m));
    }
    byte[] feed(long sequence,long expires,byte[] body)throws Exception{
        byte[] m=SecurityFeedManifest.canonical(ADS,"adaway",sequence,expires,body.length,hash(body));
        return join(m,sign(delegate,m));
    }
    void host(byte[] mandate,byte[] manifest,byte[] body){hostedMandate=mandate;hostedManifest=manifest;hostedBody=body;}

    SignedFeedBootstrap.Configuration configuration(String route)throws Exception{
        var profile=new SignedFeedBootstrap.Profile("adaway",BODY,MANIFEST,hex(hash(delegate.getPublic().getEncoded())));
        return SignedFeedBootstrap.Configuration.scopedAdvertising(profile,hex(hash(root.getPublic().getEncoded())),
                hex(hash(assets.get("signed-advertising-delegation-v2.txt"))),hex(hash(direct.getPublic().getEncoded())),route);
    }
    /** A fresh process every time: nothing survives except the private directory. */
    RuleRuntime start(Path dir,String route)throws Exception{
        var transport=new SignedFeedBootstrap.BodyTransport(){
            public byte[] fetch(String configured,String requested,SecurityFeedManifest m)throws IOException{
                ok(configured.equals(BODY)&&requested.equals(BODY));bodyRequests++;return hostedBody;
            }
            public byte[] mandate(String configured)throws IOException{
                ok(configured.equals(MANDATE));mandateRequests++;
                if(hostedMandate==null)throw new IOException("404");
                return hostedMandate;
            }
        };
        RuleRuntime r=SignedFeedBootstrap.create(dir,name->{
            byte[] v=assets.get(name);if(v==null)throw new IOException("Missing asset");return new ByteArrayInputStream(v);
        },()->now,true,true,configuration(route),transport);
        r.replaceBase(Collections.emptySet(),Collections.emptySet(),false,()->{},true,true);
        return r;
    }
    SecurityFeedCoordinator.RenewalResult renew(RuleRuntime r)throws IOException{return r.renewAdvertising(true,(f,u)->{ok(f==ADS&&u.equals(MANIFEST));return hostedManifest;});}
    static boolean blocks(RuleRuntime r,String domain){return r.current().index.blocked(domain);}

    static void delete(Path dir)throws IOException{
        try(var entries=Files.list(dir)){for(Path p:entries.toArray(Path[]::new))Files.delete(p);}Files.delete(dir);
    }

    void run()throws Exception{
        byte[] first=ascii("old.test\n"),second=ascii("new.test\nold.test\n");
        byte[] embedded=scope(delegate,1,3,NOW-DAY,NOW+79*DAY,first,7);
        assets.put("signed-root-public.der",root.getPublic().getEncoded());
        assets.put("signed-advertising-public.der",delegate.getPublic().getEncoded());
        assets.put("signed-advertising-previous-direct.der",direct.getPublic().getEncoded());
        assets.put("signed-advertising-delegation-v2.txt",embedded);
        assets.put("signed-advertising-delegation-v2.sig",sign(root,embedded));
        assets.put("signed-advertising-manifest.txt",feed(4,NOW+20*DAY,first));
        assets.put("signed-advertising-domains.txt",first);

        // Production profile: a damaged file heals, and never below the floor of the embedded mandate.
        Path hurt=Files.createTempDirectory("ads-damaged");
        try{
            start(hurt,MANDATE);Path stored=hurt.resolve("advertising-feed.bin");
            for(int cut:new int[]{0,1,30,(int)Files.size(stored)-1}){
                Files.write(stored,Arrays.copyOf(Files.readAllBytes(stored),cut));
                RuleRuntime healed=start(hurt,MANDATE);ok(healed.current().advertisingActive()&&blocks(healed,"old.test")&&healed.current().advertisingManifest.sequence()==4);
            }
            // The phone's date: corrected by a second, played with, then right again, all in the same process.
            RuleRuntime dated=start(hurt,MANDATE);now=NOW-1000;ok(dated.current().advertisingActive()&&blocks(dated,"old.test"));
            for(long wrong:new long[]{NOW+40*DAY,NOW-400*DAY}){
                now=wrong;ok(!dated.current().advertisingActive()&&!blocks(dated,"old.test"));
                try{dated.recoverAdvertising();throw new AssertionError("recovered with a wrong date");}catch(IOException refused){ok(!dated.current().advertisingActive());}
                now=NOW;ok(!dated.current().advertisingActive());dated.recoverAdvertising();ok(dated.current().advertisingActive()&&blocks(dated,"old.test"));
            }
            now=NOW+21*DAY;Files.write(stored,new byte[]{9});
            RuleRuntime late=start(hurt,MANDATE);ok(!late.current().advertisingActive());
            host(null,feed(3,now+20*DAY,first),first);
            try{renew(late);throw new AssertionError("generation below the mandate floor accepted");}catch(IOException refused){ok(!late.current().advertisingActive());}
            host(null,feed(5,now+20*DAY,first),first);ok(renew(late)==SecurityFeedCoordinator.RenewalResult.UPDATED&&late.current().advertisingActive());
        }finally{now=NOW;host(null,null,null);mandateRequests=bodyRequests=0;delete(hurt);}

        Path dir=Files.createTempDirectory("ads-mandate");
        try{
            // A record written by 0.9.4 only holds the embedded mandate's identity.
            var stream=new ByteArrayOutputStream();
            try(var out=new DataOutputStream(stream)){
                var d=SecurityManifestWire.decode(ADS,feed(5,NOW+25*DAY,first));
                out.writeInt(0x50414632);out.write(hash(embedded));out.writeLong(d.sequence);out.writeLong(d.expires);
                out.writeInt(first.length);out.write(d.digest());out.writeShort(d.signature().length);out.write(d.signature());out.write(first);
            }
            Files.write(dir.resolve("advertising-feed.bin"),stream.toByteArray());
            RuleRuntime r=start(dir,MANDATE);
            ok(r.current().advertisingManifest.sequence()==5&&blocks(r,"old.test")&&!blocks(r,"new.test"));

            // Within the current mandate, the mandate route is never contacted.
            now=NOW+20*DAY;host(null,feed(6,NOW+45*DAY,first),first);
            ok(renew(r)==SecurityFeedCoordinator.RenewalResult.UPDATED&&renew(r)==SecurityFeedCoordinator.RenewalResult.UNCHANGED);
            ok(mandateRequests==0);

            // Every refusal keeps the record and the active protection byte for byte.
            byte[] next=feed(7,now+27*DAY,second),good=mandate(root,delegate,2,6,now-1,now+80*DAY,second,13);
            byte[] state=Files.readAllBytes(dir.resolve("advertising-feed.bin"));
            byte[] altered=good.clone();altered[altered.length-2]^=1;
            byte[] otherScope=scope(delegate,2,6,now-1,now+90*DAY-1,second,14);
            List<byte[]> refused=new ArrayList<>(Arrays.asList(null,new byte[0],new byte[DelegatedFeedTrust.MAX_MANDATE_BYTES+1],altered,
                    Arrays.copyOf(good,good.length-1),ascii(new String(good,StandardCharsets.US_ASCII).toUpperCase(Locale.ROOT)),
                    join(otherScope,sign(root,scope(delegate,2,6,now-1,now+80*DAY,second,13))), // signature of another scope
                    mandate(delegate,delegate,2,6,now-1,now+80*DAY,second,13), // delegated key cannot extend itself
                    mandate(pair(),delegate,2,6,now-1,now+80*DAY,second,13),   // foreign root
                    mandate(root,pair(),2,6,now-1,now+80*DAY,second,13),       // other delegated key
                    mandate(root,delegate,1,6,now-1,now+80*DAY,second,13),     // same epoch, other content
                    mandate(root,delegate,2,2,now-1,now+80*DAY,second,9),      // lower floor
                    mandate(root,delegate,2,6,NOW-2*DAY,NOW+80*DAY,second,13), // issued before the current one
                    mandate(root,delegate,2,6,now+DAY,now+80*DAY,second,13),   // not yet valid
                    mandate(root,delegate,2,6,now-1,now+80*DAY,first,13),      // other corpus
                    mandate(root,delegate,2,7,now-1,now+80*DAY,second,13)));   // sequence outside mandate
            for(byte[] bad:refused){
                host(bad,next,second);reject(()->renew(r));
                ok(Arrays.equals(state,Files.readAllBytes(dir.resolve("advertising-feed.bin"))));
                ok(r.current().advertisingManifest.sequence()==6&&blocks(r,"old.test")&&!blocks(r,"new.test"));
            }
            ok(mandateRequests==refused.size());
            // An interrupted body download must not leave the mandate installed alone.
            host(good,next,first);reject(()->renew(r));
            ok(Arrays.equals(state,Files.readAllBytes(dir.resolve("advertising-feed.bin"))));

            host(good,next,second);
            ok(renew(r)==SecurityFeedCoordinator.RenewalResult.UPDATED&&blocks(r,"new.test"));
            int requests=mandateRequests;
            ok(renew(r)==SecurityFeedCoordinator.RenewalResult.UNCHANGED&&mandateRequests==requests);

            // Restart with the same build: the later mandate and its feed are still authenticated.
            RuleRuntime again=start(dir,MANDATE);
            ok(again.current().advertisingManifest.sequence()==7&&blocks(again,"new.test"));
            // Replayed first mandate or feed, and an older build without the route, cannot go back.
            host(join(embedded,sign(root,embedded)),feed(6,NOW+45*DAY,first),first);reject(()->renew(again));
            host(join(embedded,sign(root,embedded)),feed(9,now+20*DAY,first),first);reject(()->renew(again));
            ok(again.current().advertisingManifest.sequence()==7);

            // Two years: a mandate about every 80 days, changing corpora, a restart each time,
            // and a phone that stays off long enough to miss a whole mandate.
            long epoch=2,sequence=7;byte[] body=second;long scopeEnd=now+80*DAY,issued=now-1,floor=6;byte[] current=good;
            for(int day=1;day<=730;day++){
                now+=DAY;
                long expires=SecurityManifestWire.decode(ADS,hostedManifest).expires;
                if(scopeEnd-now<=10*DAY){
                    epoch++;floor=sequence;body=ascii("new.test\nweek"+day+".test\n");issued=now-1;scopeEnd=now+80*DAY;
                    current=mandate(root,delegate,epoch,floor,issued,scopeEnd,body,floor+8);
                    host(current,feed(++sequence,Math.min(now+30*DAY,scopeEnd),body),body);
                }else if(day==1||expires-now<=7*DAY)host(current,feed(++sequence,Math.min(now+30*DAY,scopeEnd),body),body);
                if(day>=200&&day<320)continue;
                if(day%9!=0&&day!=320)continue;
                RuleRuntime phone=start(dir,MANDATE);
                renew(phone);
                ok(phone.current().advertisingManifest.sequence()==sequence&&blocks(phone,"new.test"));
            }
            ok(epoch>=11);
        }finally{delete(dir);}

        // First installation long after the embedded mandate expired.
        Path late=Files.createTempDirectory("ads-mandate-late");
        try{
            RuleRuntime r=start(late,MANDATE);
            ok(r.current().advertisingManifest==null&&!blocks(r,"new.test"));
            ok(renew(r)==SecurityFeedCoordinator.RenewalResult.UPDATED&&blocks(r,"new.test"));
            now+=100*DAY;
            ok(start(late,MANDATE).current().advertisingManifest==null); // never active past expiry
        }finally{delete(late);}

        // A build without the route keeps the previous, strictly embedded behaviour.
        Path closed=Files.createTempDirectory("ads-mandate-closed");
        try{
            now=NOW;int requests=mandateRequests;RuleRuntime r=start(closed,null);
            host(mandate(root,delegate,2,4,now-1,now+80*DAY,second,11),feed(5,now+20*DAY,second),second);
            reject(()->renew(r));ok(mandateRequests==requests&&r.current().advertisingManifest.sequence()==4);
        }finally{delete(closed);}
        reject(()->configurationCheck());
        System.out.println("AdsMandateRenewalTest OK (0.9.4 upgrade, refusals, atomic succession, two years, late install)");
    }
    void configurationCheck()throws Exception{
        Path dir=Files.createTempDirectory("ads-mandate-route");
        try{start(dir,MANIFEST);}finally{Files.deleteIfExists(dir);} // mandate route must be distinct
    }
    /** The reviewed production mandate, in the exact wire format Pépouz’ Filter Lab exports. */
    static void production()throws Exception{
        Path dir=Path.of("docs/codex/qualification-ads-g4/android");
        var keys=KeyFactory.getInstance("RSA");
        PublicKey root=keys.generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(dir.resolve("signed-root-public.der"))));
        PublicKey key=keys.generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(dir.resolve("signed-advertising-public.der"))));
        byte[] scope=Files.readAllBytes(dir.resolve("signed-advertising-delegation-v2.txt")),signature=Files.readAllBytes(dir.resolve("signed-advertising-delegation-v2.sig"));
        var trust=DelegatedFeedTrust.decodeV2ForStore(ADS,"adaway",key,root,hash(root.getEncoded()),hash(scope),scope,signature);
        byte[] wire=join(scope,signature);
        ok(Arrays.equals(wire,trust.mandate())&&hex(hash(wire)).equals("2203cc5bea6ad86aaa300c046f19228fd392dc38944e7bc8f264b2cd4210ff06"));
        ok(Arrays.equals(trust.decodeMandate(wire).checkpointIdentity(),hash(scope)));
        reject(()->trust.decodeMandate(wire).requireSuccessorOf(trust));
        ok(trust.admits(SecurityManifestWire.decode(ADS,Files.readAllBytes(dir.resolve("signed-advertising-manifest.txt"))),1798000000000L));
    }
    public static void main(String[] args)throws Exception{production();new AdsMandateRenewalTest().run();}
}
