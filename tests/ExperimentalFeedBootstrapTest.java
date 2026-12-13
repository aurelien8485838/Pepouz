package fr.bloquepub.app;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public final class ExperimentalFeedBootstrapTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("check "+(checks+1));checks++;}
    public static void main(String[] args)throws Exception {
        Path assets=Path.of(args[0]);
        long expiry=SecurityManifestWire.decode(Files.readAllBytes(assets.resolve("experimental-manifest.txt"))).expires;
        var domains=SecurityDomainFeed.read(Files.newInputStream(assets.resolve("experimental-domains.txt")));
        ok(domains.size()==127749);
        Iterator<String> it=domains.iterator();String allowed=it.next(),blocked=it.next();
        while(blocked.endsWith("."+allowed))blocked=it.next();
        Path dir=Files.createTempDirectory("pepouz-exp");
        ExperimentalFeedBootstrap.Assets source=name->Files.newInputStream(assets.resolve(name));
        var now=new java.util.concurrent.atomic.AtomicLong(expiry-1000);
        var runtime=ExperimentalFeedBootstrap.create(dir,source,now::get);
        runtime.replaceBase(Set.of("ads.example"),Set.of(allowed),false,()->{});
        ok(runtime.current().protection==SecurityRulePublication.Protection.ACTIVE);
        ok(runtime.current().blocked(blocked)&&runtime.current().blocked("ads.example")&&runtime.current().blocked(allowed));
        var active=runtime.current();
        now.set(expiry-1);
        ok(runtime.current()==active);
        now.set(expiry);
        var fallback=runtime.current();
        ok(fallback.protection==SecurityRulePublication.Protection.EXPIRED && fallback.manifest==null);
        ok(fallback.generation()!=active.generation());
        ok(fallback.blocked("ads.example")&&!fallback.blocked(blocked)&&!fallback.blocked(allowed));
        ok(runtime.current()==fallback);
        now.set(expiry-1000);
        ok(runtime.current()==fallback);
        var restarted=ExperimentalFeedBootstrap.create(dir,name->{if(name.equals("experimental-domains.txt"))throw new IOException("must not reseed");return source.open(name);},()->expiry-1000);
        restarted.replaceBase(Set.of("ads.example"),Set.of(allowed),false,()->{});
        ok(restarted.current().protection==SecurityRulePublication.Protection.ACTIVE);
        ok(restarted.current().blocked(blocked));
        var disabled=ExperimentalFeedBootstrap.create(dir,source,()->expiry-1000,false);
        disabled.replaceBase(Set.of("ads.example"),Set.of(allowed),false,()->{});
        ok(disabled.current().protection==SecurityRulePublication.Protection.DISABLED);
        ok(disabled.current().manifest==null&&disabled.current().blocked("ads.example")&&!disabled.current().blocked(blocked));
        disabled.setSecurityEnabled(true);
        ok(disabled.current().protection==SecurityRulePublication.Protection.ACTIVE&&disabled.current().blocked(blocked));
        var disabledAgain=ExperimentalFeedBootstrap.create(dir,source,()->expiry,false);
        disabledAgain.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
        ok(disabledAgain.current().protection==SecurityRulePublication.Protection.DISABLED);
        disabledAgain.setSecurityEnabled(true);
        ok(disabledAgain.current().protection==SecurityRulePublication.Protection.UNAVAILABLE);
        ok(disabledAgain.current().manifest==null);
        ok(disabledAgain.current().blocked("ads.example")&&!disabledAgain.current().blocked(blocked));
        disabledAgain.setSecurityEnabled(false);
        ok(disabledAgain.current().protection==SecurityRulePublication.Protection.DISABLED);
        Path empty=Files.createTempDirectory("pepouz-exp-empty");
        try {
            var missing=ExperimentalFeedBootstrap.create(empty,source,()->expiry,false);
            missing.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
            missing.setSecurityEnabled(true);
            ok(missing.current().protection==SecurityRulePublication.Protection.UNAVAILABLE);
            ok(missing.current().manifest==null&&missing.current().blocked("ads.example")&&!missing.current().blocked(blocked));
        } finally {
            try(var files=Files.walk(empty)){for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);}
        }
        var expired=ExperimentalFeedBootstrap.create(dir,source,()->expiry);
        expired.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
        ok(expired.current().manifest==null&&expired.current().blocked("ads.example")&&!expired.current().blocked(blocked));
        for(boolean cyber:new boolean[]{false,true})for(boolean ads:new boolean[]{false,true}){
            var choice=ExperimentalFeedBootstrap.create(dir,source,()->expiry-1000,cyber,ads);
            choice.replaceBase(Set.of("ads.example"),Set.of(allowed),false,()->{});
            ok(choice.current().advertisingEnabled==ads);
            ok(choice.current().blocked("ads.example")==ads);
            ok(choice.current().blocked(blocked)==cyber);
            ok(choice.current().blocked(allowed)==cyber);
        }
        var noFilterExpired=ExperimentalFeedBootstrap.create(dir,source,()->expiry,true,false);
        noFilterExpired.replaceBase(Set.of("ads.example"),Set.of(allowed),false,()->{});
        ok(!noFilterExpired.current().advertisingEnabled);
        ok(noFilterExpired.current().manifest==null);
        ok(!noFilterExpired.current().blocked("ads.example")&&!noFilterExpired.current().blocked(blocked));
        Path other=Files.createTempDirectory("pepouz-exp-bad");
        var bad=ExperimentalFeedBootstrap.create(other,name->{if(name.equals("experimental-domains.txt"))return new ByteArrayInputStream(new byte[]{1});return source.open(name);},()->expiry-1000);
        bad.replaceBase(Set.of("ads.example"),Set.of(),false,()->{});
        ok(bad.current().manifest==null&&bad.current().blocked("ads.example"));
        ok(!Files.exists(other.resolve("security-feed.bin")));
        System.out.println("ExperimentalFeedBootstrap: "+checks+" checks passed");
    }
}
