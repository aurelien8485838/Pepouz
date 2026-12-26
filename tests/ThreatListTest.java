package fr.pepouz.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.FileTime;
import java.security.*;
import java.util.*;

/** The automatic threat list beside the scoped advertising list, and the optional reinforced rules.
 * Real signatures, bootstrap, store and runtime; no network. */
public final class ThreatListTest {
    private static final long NOW=1800000000000L,DAY=86400000L;
    private static final SecurityFeedManifest.Family S=SecurityFeedManifest.Family.SECURITY,A=SecurityFeedManifest.Family.ADVERTISING;
    private static final String AB="https://e.invalid/ads",AM="https://e.invalid/adsm",SB="https://e.invalid/threats",SM="https://e.invalid/threatsm";
    interface Checked{void run()throws Exception;}
    static int checks;
    static void ok(boolean v){checks++;if(!v)throw new AssertionError("check "+checks);}
    static void reject(Checked c)throws Exception{try{c.run();}catch(IOException e){checks++;return;}throw new AssertionError("accepted after check "+checks);}
    static byte[] ascii(String s){return s.getBytes(StandardCharsets.US_ASCII);}
    static byte[] manifest(KeyPair k,SecurityFeedManifest.Family f,String source,long seq,long expires,byte[] body)throws Exception{
        byte[] h=AdsMandateRenewalTest.hash(body);
        return SecurityManifestWire.encode(f,source,seq,expires,body.length,h,AdsMandateRenewalTest.sign(k,SecurityFeedManifest.canonical(f,source,seq,expires,body.length,h)));
    }
    static byte[] names(String prefix,int count){StringBuilder b=new StringBuilder();for(int i=0;i<count;i++)b.append(prefix).append(i).append(".example\n");return ascii(b.toString());}
    static Set<String> set(byte[] body)throws IOException{return SecurityDomainFeed.read(new ByteArrayInputStream(body));}

    static void limits()throws Exception{
        ListLimits real=ListLimits.read(Files.readAllBytes(Path.of("app/src/main/assets/never-blocked.txt")));
        real.check(null,Set.of("ameli-faux.fr","google.com.evil.example","notgoogle.com"),0);
        for(String cut:new String[]{"google.com","ameli.fr","impots.gouv.fr","gouv.fr","pages.dev","pepouze-filters.pages.dev","cloudflare-dns.com","dns.google","ledepanneurnumerique.fr","one.one"})
            reject(()->real.check(null,Set.of("evil.example",cut),0));
        // One below an essential service stays possible: sites.google.com pages do carry frauds.
        real.check(null,Set.of("fraude.gouv.fr.example","x.sites.google.com"),0);
        ListLimits l=new ListLimits(Set.of("bank.example.org"));
        l.check(null,set(names("a",ListLimits.MAX_NAMES)),0);
        reject(()->l.check(null,set(names("a",ListLimits.MAX_NAMES+1)),0));
        Set<String> old=set(names("a",10)),max=set(names("b",ListLimits.NEW_PER_DAY)),over=set(names("b",ListLimits.NEW_PER_DAY+1));
        l.check(old,max,0);l.check(old,max,-5*DAY);reject(()->l.check(old,over,0));reject(()->l.check(old,over,DAY-1));reject(()->l.check(old,over,-5*DAY));
        l.check(old,over,DAY);
        Set<String> catchUp=set(names("b",ListLimits.NEW_PER_DAY*ListLimits.MAX_DAYS)),flood=set(names("b",ListLimits.NEW_PER_DAY*ListLimits.MAX_DAYS+1));
        l.check(old,catchUp,900*DAY);reject(()->l.check(old,flood,Long.MAX_VALUE));
        reject(()->new ListLimits(Set.of()));reject(()->ListLimits.read(ascii("# only words\n")));reject(()->ListLimits.read(ascii("bad name\n")));
    }

    final KeyPair root=AdsMandateRenewalTest.pair(),delegate=AdsMandateRenewalTest.pair(),direct=AdsMandateRenewalTest.pair(),threat=AdsMandateRenewalTest.pair();
    final Map<String,byte[]> assets=new HashMap<>();
    long now=NOW;byte[] threatBody,adsBody=ascii("pepouz:ads:scope:v1\ne:ads.example\ns:track.example\n");boolean noAds;
    ThreatListTest()throws Exception{}
    static String pin(byte[] b)throws Exception{return AdsMandateRenewalTest.hex(AdsMandateRenewalTest.hash(b));}
    RuleRuntime start(Path dir,Set<String> allow)throws Exception{
        var ads=new SignedFeedBootstrap.Profile("adaway",AB,AM,pin(delegate.getPublic().getEncoded()));
        var threats=new SignedFeedBootstrap.Profile("pepouz-menaces",SB,SM,pin(threat.getPublic().getEncoded()));
        var c=SignedFeedBootstrap.Configuration.scopedAdvertising(ads,pin(root.getPublic().getEncoded()),
                pin(assets.get("signed-advertising-delegation-v2.txt")),pin(direct.getPublic().getEncoded())).withThreats(threats);
        RuleRuntime r=SignedFeedBootstrap.create(dir,name->{byte[] v=assets.get(name);if(v==null)throw new FileNotFoundException(name);return new ByteArrayInputStream(v);},
                ()->now,true,true,c,(configured,requested,m)->m.family()==S?threatBody:adsBody);
        r.replaceBase(Collections.emptySet(),new HashSet<>(allow),false,()->{},true,true);return r;
    }
    void renew(RuleRuntime r,KeyPair k,long seq,long expires,byte[] body)throws Exception{
        threatBody=body;byte[] wire=manifest(k,S,"pepouz-menaces",seq,expires,body);r.renewSecurity(true,(f,u)->{ok(f==S&&u.equals(SM));return wire;});
    }
    static boolean blocks(RuleRuntime r,String n){return r.current().index.blocked(n);}

    void run()throws Exception{
        byte[] scope=DelegatedFeedTrust.canonicalV2(A,"adaway",delegate.getPublic(),1,3,NOW-DAY,NOW+79*DAY,AdsMandateRenewalTest.hash(adsBody),4,7);
        assets.put("signed-root-public.der",root.getPublic().getEncoded());assets.put("signed-advertising-public.der",delegate.getPublic().getEncoded());
        assets.put("signed-advertising-previous-direct.der",direct.getPublic().getEncoded());assets.put("signed-advertising-delegation-v2.txt",scope);
        assets.put("signed-advertising-delegation-v2.sig",AdsMandateRenewalTest.sign(root,scope));
        assets.put("signed-advertising-manifest.txt",manifest(delegate,A,"adaway",4,NOW+20*DAY,adsBody));assets.put("signed-advertising-domains.txt",adsBody);
        assets.put("signed-security-public.der",threat.getPublic().getEncoded());assets.put("never-blocked.txt",ascii("# essentiels\nbank.example.org\n"));
        Path dir=Files.createTempDirectory("threats");
        try{
            // No list yet: advertising works and the threat layer says so, without failing the start.
            RuleRuntime r=start(dir,Set.of());
            ok(blocks(r,"ads.example")&&r.current().protection==SecurityRulePublication.Protection.UNAVAILABLE);
            byte[] first=ascii("fraude.example.net\n");
            renew(r,threat,1,NOW+6*DAY,first);
            ok(r.current().protection==SecurityRulePublication.Protection.ACTIVE&&blocks(r,"www.fraude.example.net")&&blocks(r,"ads.example"));
            Path file=dir.resolve("security-feed.bin");Files.setLastModifiedTime(file,FileTime.fromMillis(NOW));byte[] kept=Files.readAllBytes(file);
            // Every refusal leaves the list in force untouched, byte for byte.
            byte[] flood=names("x",ListLimits.NEW_PER_DAY+1);
            reject(()->renew(r,threat,2,NOW+6*DAY,ascii("bank.example.org\n")));
            reject(()->renew(r,threat,2,NOW+6*DAY,ascii("example.org\n")));
            reject(()->renew(r,threat,2,NOW+6*DAY,flood));
            reject(()->renew(r,delegate,2,NOW+6*DAY,ascii("other.example.net\n")));          // the advertising key cannot sign threats
            reject(()->renew(r,root,2,NOW+6*DAY,ascii("other.example.net\n")));
            reject(()->renew(r,threat,1,NOW+6*DAY,ascii("other.example.net\n")));
            reject(()->renew(r,threat,2,NOW+8*DAY,ascii("other.example.net\n")));            // more than seven days
            ok(Arrays.equals(kept,Files.readAllBytes(file))&&blocks(r,"fraude.example.net")&&blocks(r,"ads.example")&&!blocks(r,"bank.example.org"));
            // The same large step is accepted once a day has passed: a phone is never stuck.
            now=NOW+DAY;renew(r,threat,2,NOW+7*DAY,flood);ok(blocks(r,"x500.example")&&!blocks(r,"fraude.example.net"));
            // An old list goes away; the advertising list and the application continue, restart included.
            now=NOW+8*DAY;ok(r.current().protection==SecurityRulePublication.Protection.EXPIRED&&!blocks(r,"x5.example")&&blocks(r,"ads.example"));
            RuleRuntime again=start(dir,Set.of());ok(again.current().protection==SecurityRulePublication.Protection.UNAVAILABLE&&blocks(again,"ads.example"));
            Files.setLastModifiedTime(file,FileTime.fromMillis(NOW+DAY));
            renew(again,threat,3,now+6*DAY,names("y",ListLimits.NEW_PER_DAY*8));ok(blocks(again,"y3999.example"));
            // The user's switch removes and restores the threat layer alone.
            again.setSecurityEnabled(false);ok(!blocks(again,"y1.example")&&blocks(again,"ads.example"));again.setSecurityEnabled(true);ok(blocks(again,"y1.example"));

            // Reinforced rules: nothing without a request, exceptions of the user win, survive restart only through the caller's choice.
            var extra=ScopedAdvertisingFeed.parse(new ByteArrayInputStream(ascii("pepouz:ads:scope:v1\ne:tags.example\ns:mixed.example\n")));
            RuleRuntime q=start(dir,Set.of("ok.mixed.example"));
            ok(!blocks(q,"tags.example")&&!blocks(q,"a.mixed.example"));
            Object before=q.current().generation();q.setReinforced(extra);
            ok(q.current().generation()!=before&&blocks(q,"tags.example")&&!blocks(q,"x.tags.example")&&blocks(q,"a.mixed.example")&&!blocks(q,"ok.mixed.example")&&blocks(q,"ads.example")&&blocks(q,"y1.example"));
            q.setReinforced(extra);
            q.setAdvertisingEnabled(false);ok(!blocks(q,"tags.example")&&!blocks(q,"ads.example"));
            q.setReinforced(null);q.setAdvertisingEnabled(true);ok(!blocks(q,"tags.example")&&blocks(q,"ads.example"));
            q.setReinforced(extra);q.replaceBase(Collections.emptySet(),Collections.emptySet(),false,()->{},true,true);ok(blocks(q,"tags.example")&&blocks(q,"ok.mixed.example"));
            q.prepareReinforced(null);ok(blocks(q,"tags.example"));q.replaceBase(Collections.emptySet(),Collections.emptySet(),false,()->{},true,true);ok(!blocks(q,"tags.example"));
            Thread.currentThread().interrupt();reject(()->q.setReinforced(extra));Thread.interrupted();ok(!blocks(q,"tags.example"));
            // A lost advertising list never leaves reinforced rules alone in force.
            now=NOW+21*DAY;q.setReinforced(extra);ok(!q.current().advertisingActive()&&!blocks(q,"tags.example"));
        }finally{AdsMandateRenewalTest.delete(dir);}
    }
    // ---- Automatic advertising list, under a mandate where the root no longer fixes the content
    private static final String OB="https://e.invalid/auto",OM="https://e.invalid/autom",OD="https://e.invalid/autod";
    private static final byte[] OPEN=new byte[32];
    byte[] autoBody,autoManifest,autoMandate,classicManifest,classicBody;int classicAsked;
    byte[] mandate(KeyPair signer,long epoch,long floor,long issued,long expires,byte[] digest,long max)throws Exception{
        byte[] m=DelegatedFeedTrust.canonicalV2(A,"adaway",delegate.getPublic(),epoch,floor,issued,expires,digest,floor+1,max);
        return AdsMandateRenewalTest.join(m,AdsMandateRenewalTest.sign(signer,m));
    }
    static byte[] ads(int from,int to,String... more){
        StringBuilder b=new StringBuilder("pepouz:ads:scope:v1\n");for(int i=from;i<to;i++)b.append("e:ad").append(i).append(".example\n");for(String m:more)b.append(m).append('\n');return ascii(b.toString());
    }
    RuleRuntime automatic(Path dir,boolean route)throws Exception{
        var profile=new SignedFeedBootstrap.Profile("adaway",AB,AM,pin(delegate.getPublic().getEncoded()));
        var c=SignedFeedBootstrap.Configuration.scopedAdvertising(profile,pin(root.getPublic().getEncoded()),pin(assets.get("signed-advertising-delegation-v2.txt")),pin(direct.getPublic().getEncoded()));
        if(route)c=c.withAutomaticAdvertising(OB,OM,OD);
        var transport=new SignedFeedBootstrap.BodyTransport(){
            public byte[] fetch(String configured,String requested,SecurityFeedManifest m)throws IOException{ok(configured.equals(requested));return requested.equals(OB)?autoBody:classicBody;}
            public byte[] mandate(String u)throws IOException{ok(u.equals(OD));if(autoMandate==null)throw new IOException("404");return autoMandate;}
        };
        RuleRuntime r=SignedFeedBootstrap.create(dir,name->{byte[] v=assets.get(name);if(v==null)throw new FileNotFoundException(name);return new ByteArrayInputStream(v);},()->now,true,true,c,transport);
        r.replaceBase(Collections.emptySet(),Collections.emptySet(),false,()->{},true,true);return r;
    }
    SecurityFeedCoordinator.RenewalResult check(RuleRuntime r)throws IOException{
        return r.renewAdvertising(true,(f,u)->{byte[] v;if(u.equals(OM))v=autoManifest;else{ok(u.equals(AM));classicAsked++;v=classicManifest;}if(v==null)throw new IOException("404");return v;});
    }
    void offer(long seq,byte[] body)throws Exception{autoBody=body;autoManifest=manifest(delegate,A,"adaway",seq,now+29*DAY,body);}
    void automaticAds()throws Exception{
        now=NOW;adsBody=ads(0,900);classicBody=adsBody;
        byte[] scope=DelegatedFeedTrust.canonicalV2(A,"adaway",delegate.getPublic(),1,3,NOW-DAY,NOW+79*DAY,AdsMandateRenewalTest.hash(adsBody),4,7);
        assets.put("signed-advertising-delegation-v2.txt",scope);assets.put("signed-advertising-delegation-v2.sig",AdsMandateRenewalTest.sign(root,scope));
        assets.put("signed-advertising-manifest.txt",manifest(delegate,A,"adaway",4,NOW+20*DAY,adsBody));assets.put("signed-advertising-domains.txt",adsBody);
        Path dir=Files.createTempDirectory("auto");Path file=dir.resolve("advertising-feed.bin");
        try{
            RuleRuntime r=automatic(dir,true);
            // Nothing on the new route: the former one serves as before.
            classicManifest=manifest(delegate,A,"adaway",5,NOW+25*DAY,adsBody);ok(check(r)==SecurityFeedCoordinator.RenewalResult.UPDATED&&classicAsked==1&&blocks(r,"ad1.example"));
            Files.setLastModifiedTime(file,FileTime.fromMillis(NOW));
            byte[] good=mandate(root,2,5,NOW-1,NOW+1000*DAY,OPEN,4000);
            // Whatever is wrong with the new route, the phone stays on the former one and on its list.
            byte[][] mandates={null,mandate(delegate,2,5,NOW-1,NOW+1000*DAY,OPEN,4000),mandate(threat,2,5,NOW-1,NOW+1000*DAY,OPEN,4000),mandate(root,1,5,NOW-1,NOW+1000*DAY,OPEN,4000),
                    ascii(new String(good,StandardCharsets.US_ASCII).replace("delegation.v3","delegation.v2")),mandate(root,2,2,NOW-DAY-1,NOW+1000*DAY,OPEN,4000)};
            for(byte[] m:mandates){autoMandate=m;offer(8,ads(0,950));int asked=classicAsked;ok(check(r)==SecurityFeedCoordinator.RenewalResult.UNCHANGED&&classicAsked==asked+1&&!blocks(r,"ad940.example"));}
            autoMandate=good;
            byte[][] bodies={ads(0,900+ListLimits.NEW_ADS_PER_DAY+1),ads(0,500),ads(0,900,"e:bank.example.org"),ads(0,900,"s:example.org"),ads(0,900,"s:bank.example.org")};
            for(byte[] body:bodies){offer(8,body);ok(check(r)==SecurityFeedCoordinator.RenewalResult.UNCHANGED&&r.current().advertisingManifest.sequence()==5);}
            offer(8,ads(0,900));autoBody=ads(0,901);ok(check(r)==SecurityFeedCoordinator.RenewalResult.UNCHANGED);     // list and manifest of two different days
            // A right one: adopted, kept after a restart, and the former route is no longer asked.
            offer(8,ads(100,1000,"e:sub.bank.example.org"));int asked=classicAsked;ok(check(r)==SecurityFeedCoordinator.RenewalResult.UPDATED&&classicAsked==asked);
            ok(blocks(r,"ad999.example")&&!blocks(r,"ad50.example")&&!blocks(r,"bank.example.org"));
            ok(check(r)==SecurityFeedCoordinator.RenewalResult.UNCHANGED);
            r=automatic(dir,true);ok(blocks(r,"ad999.example")&&r.current().advertisingManifest.sequence()==8);
            Files.setLastModifiedTime(file,FileTime.fromMillis(NOW));RuleRuntime kept=r;byte[] bytes=Files.readAllBytes(file);
            classicManifest=manifest(delegate,A,"adaway",30,NOW+25*DAY,adsBody);
            offer(9,ads(0,2000));reject(()->check(kept));offer(9,ads(100,300));reject(()->check(kept));autoManifest=null;reject(()->check(kept));
            offer(9,ads(100,1000,"s:org"));reject(()->check(kept));offer(4100,ads(100,1000));reject(()->check(kept));
            ok(classicAsked==asked&&Arrays.equals(bytes,Files.readAllBytes(file))&&blocks(kept,"ad999.example"));
            // Days pass: the allowance grows, a phone left aside catches up.
            now=NOW+4*DAY;offer(9,ads(0,2000));ok(check(kept)==SecurityFeedCoordinator.RenewalResult.UPDATED&&blocks(kept,"ad1999.example"));
            // A version without the automatic route, or without limits, never extends an open mandate by itself.
            RuleRuntime without=automatic(dir,false);ok(blocks(without,"ad1999.example"));classicManifest=autoManifest=manifest(delegate,A,"adaway",10,now+20*DAY,classicBody);reject(()->check(without));
            offer(10,ads(0,2000));
            now=NOW+1001*DAY;reject(()->check(kept));                                                                // the open mandate itself has an end
        }finally{AdsMandateRenewalTest.delete(dir);}
        for(long days:new long[]{1101})reject(()->mandate(root,2,5,NOW,NOW+days*DAY,OPEN,4000));
        reject(()->mandate(root,2,5,NOW,NOW+DAY,OPEN,5006));reject(()->mandate(root,2,5,NOW,NOW+91*DAY,AdsMandateRenewalTest.hash(OPEN),9));
    }
    public static void main(String[] a)throws Exception{
        limits();var t=new ThreatListTest();t.run();t.automaticAds();
        // Written and signed by the factory's own program with a throwaway key: both sides read the same format.
        Path f=Path.of("tests/fixtures/threats");byte[] body=Files.readAllBytes(f.resolve("menaces.txt"));
        PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(f.resolve("public.der"))));
        var d=SecurityManifestWire.decode(S,Files.readAllBytes(f.resolve("menaces-manifeste.txt")));
        SecurityFeedManifest.requireFresh(S,d.expires,NOW);
        ok(SecurityFeedManifest.verify("pepouz-menaces",key,0,NOW,d.source,d.sequence,d.expires,d.length,d.digest(),d.signature()).sequence()==1);
        ok(Arrays.equals(d.digest(),AdsMandateRenewalTest.hash(body))&&set(body).equals(Set.of("ameli-remb.example.fr","fraude.example.com")));
        var rsa=KeyFactory.getInstance("RSA");byte[] rootDer=Files.readAllBytes(f.resolve("root.der")),wire=Files.readAllBytes(f.resolve("pubs-mandat.txt"));
        int cut=new String(wire,StandardCharsets.US_ASCII).lastIndexOf('\n',wire.length-2)+1;byte[] message=Arrays.copyOf(wire,cut),signature=HexFormat.of().parseHex(new String(wire,cut,wire.length-cut-1,StandardCharsets.US_ASCII));
        var trust=DelegatedFeedTrust.decodeV2(A,"adaway",rsa.generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(f.resolve("delegate.der")))),
                rsa.generatePublic(new java.security.spec.X509EncodedKeySpec(rootDer)),AdsMandateRenewalTest.hash(rootDer),AdsMandateRenewalTest.hash(message),message,signature,NOW);
        ok(trust.open()&&Arrays.equals(trust.mandate(),wire));byte[] pubs=Files.readAllBytes(f.resolve("pubs.txt"));
        var declared=SecurityManifestWire.decode(A,Files.readAllBytes(f.resolve("pubs-manifeste.txt")));
        ok(trust.verifyFeed(declared,31,NOW).sequence()==32&&Arrays.equals(declared.digest(),AdsMandateRenewalTest.hash(pubs))&&ScopedAdvertisingFeed.signed(pubs).exact.size()==3000);
        // The list shipped with the application is readable, short, and never touches an essential service or the names kept for everyone's safety.
        var shipped=ScopedAdvertisingFeed.parse(Files.newInputStream(Path.of("app/src/main/assets/reinforced.txt")));
        ok(shipped.exact.size()+shipped.suffix.size()<=60);
        Set<String> all=new HashSet<>(shipped.exact);all.addAll(shipped.suffix);
        ListLimits.read(Files.readAllBytes(Path.of("app/src/main/assets/never-blocked.txt"))).check(null,all,0);
        for(String forbidden:new String[]{"js.stripe.com","accounts.google.com","geo.captcha-delivery.com","ct.captcha-delivery.com","sdk.privacy-center.org","cdn.cookielaw.org","www.google.com","api.poool.fr","gate.first-id.fr"})
            for(String suffix:shipped.suffix)ok(!forbidden.equals(suffix)&&!forbidden.endsWith("."+suffix)&&!shipped.exact.contains(forbidden));
        System.out.println("Threat list and reinforced rules: "+checks+" assertions OK; real signatures, no network");
    }
}
