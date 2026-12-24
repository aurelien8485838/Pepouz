package fr.pepouz.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetManager;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Runs in a fresh host JVM per combination; Android APIs are test doubles. */
public final class RulesPrestartTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("check "+(checks+1));checks++;}
    private interface Checked {void run()throws IOException;}
    private static IOException reject(Checked c)throws IOException{
        try{c.run();throw new AssertionError("expected IOException");}catch(IOException e){checks++;return e;}
    }
    private static final class Preferences implements SharedPreferences {
        private final Map<String,Object> values=new HashMap<>();
        int failedWrites;
        boolean throwRepair, interruptAfterCommit;
        Runnable duringCommit;
        public String getString(String k,String d){return (String)values.getOrDefault(k,d);}
        public long getLong(String k,long d){return (Long)values.getOrDefault(k,d);}
        public boolean getBoolean(String k,boolean d){return (Boolean)values.getOrDefault(k,d);}
        public boolean contains(String key){return values.containsKey(key);}
        public Editor edit(){return new Editor(){
            private final Map<String,Object> changes=new HashMap<>();
            public Editor putString(String k,String v){changes.put(k,v);return this;}
            public Editor putBoolean(String k,boolean v){changes.put(k,v);return this;}
            public Editor putLong(String k,long v){changes.put(k,v);return this;}
            public Editor remove(String k){changes.put(k,null);return this;}
            public boolean commit(){
                // Model a repair which throws before the in-memory map can be restored.
                if(throwRepair&&failedWrites==0){throwRepair=false;throw new IllegalStateException("injected repair failure");}
                // A failed disk write can still change in-memory preferences on Android.
                changes.forEach((k,v)->{if(v==null)values.remove(k);else values.put(k,v);});
                if(duringCommit!=null){Runnable hook=duringCommit;duringCommit=null;hook.run();}
                if(failedWrites>0){failedWrites--;return false;}
                if(interruptAfterCommit){interruptAfterCommit=false;Thread.currentThread().interrupt();}
                return true;
            }
            public void apply(){commit();}
        };}
    }
    private static final class LocalContext extends Context {
        final Preferences prefs=new Preferences();
        final Path directory,assets;
        int assetOpens;
        boolean failAssets, failStorage;
        Runnable duringAssetOpen;
        LocalContext(Path directory,Path assets){this.directory=directory;this.assets=assets;}
        public File getFilesDir(){return directory.toFile();}
        public File getNoBackupFilesDir(){return (failStorage?directory.resolve("missing-parent"):directory).toFile();}
        public File getCacheDir(){return directory.toFile();}
        public SharedPreferences getSharedPreferences(String name,int mode){return prefs;}
        public AssetManager getAssets(){return new AssetManager(){
            public InputStream open(String name)throws IOException{
                assetOpens++;
                if(duringAssetOpen!=null){Runnable hook=duringAssetOpen;duringAssetOpen=null;hook.run();}
                if(failAssets)throw new IOException("injected asset failure");
                if(name.equals("domains.txt"))return new ByteArrayInputStream("ads.test\nallowed.test\n".getBytes(StandardCharsets.US_ASCII));
                return Files.newInputStream(assets.resolve(name));
            }
        };}
    }
    private static void publish(LocalContext c,boolean refresh)throws IOException{
        if(!refresh){Rules.load(c);return;}
        StringBuilder text=new StringBuilder("refresh.test\n");
        for(int i=0;i<1000;i++)text.append("domain-").append(i).append(".test\n");
        try(RuleStaging staged=new RuleStaging(c.getCacheDir())){
            staged.receive(new ByteArrayInputStream(text.toString().getBytes(StandardCharsets.US_ASCII)));
            Rules.publishRefresh(c,staged);
        }
    }
    /** New process with pre-existing preferences, before any in-memory confirmed value. */
    private static void persisted(String assets,String variant)throws Exception{
        Path directory=Files.createTempDirectory("rules-security-exceptions-");
        try{
            LocalContext c=new LocalContext(directory,Path.of(assets));
            String threat=SecurityDomainFeed.read(Files.newInputStream(c.assets.resolve("experimental-domains.txt"))).iterator().next();
            c.prefs.edit().putString("exceptions",threat).commit();
            switch(variant){
                case "valid":c.prefs.edit().putString("security_exceptions",threat+"\nads.test").commit();break;
                case "invalid":c.prefs.edit().putString("security_exceptions",threat+" https://invalid.test").commit();break;
                case "type":c.prefs.edit().putBoolean("security_exceptions",true).commit();break;
                default:throw new AssertionError("unknown test variant");
            }
            String raw=Rules.securityExceptionsRequested(c);
            ok(Rules.securityExceptionSet(raw).contains(threat)==variant.equals("valid"));
            ok(Rules.securityExceptionSet(raw).contains("ads.test")==variant.equals("valid"));
            Rules.load(c);
            boolean fresh=Rules.current().protection==SecurityRulePublication.Protection.ACTIVE;
            if(fresh){ok((Rules.current().decision(threat)==FilterIndex.Decision.SECURITY)!=variant.equals("valid"));ok(Rules.current().index.hasSecurityExceptions()==variant.equals("valid"));}
            ok(Rules.current().decision("ads.test")==FilterIndex.Decision.ADVERTISING);
            publish(c,true);
            if(fresh){ok((Rules.current().decision(threat)==FilterIndex.Decision.SECURITY)!=variant.equals("valid"));ok(Rules.current().index.hasSecurityExceptions()==variant.equals("valid"));}
            ok(Rules.current().decision("ads.test")==FilterIndex.Decision.ADVERTISING);
            System.out.printf("RulesPrestart persisted %s (fresh=%s): %d assertions OK%n",variant,fresh,checks);
        }finally{try(var files=Files.walk(directory)){for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);}}
    }
    private static void coldMaintenance(String assets)throws Exception{
        Path directory=Files.createTempDirectory("rules-cold-maintenance-");
        try{
            LocalContext c=new LocalContext(directory,Path.of(assets));
            c.prefs.edit().putBoolean("experimental_security_enabled",false).commit();
            c.prefs.edit().putBoolean("experimental_advertising_enabled",true).commit();
            ok(!Rules.current().loaded);
            c.failAssets=true;
            reject(()->Rules.usesSignedAdvertising(c));
            ok(!Rules.current().loaded);
            ok(!Rules.maintainSigned(c,true));
            ok(!Rules.current().loaded);
            c.failAssets=false;
            Thread.currentThread().interrupt();
            try{ok(!Rules.maintainSigned(c,true));ok(Thread.currentThread().isInterrupted());}
            finally{Thread.interrupted();}
            ok(!Rules.current().loaded);
            ok(Rules.maintainSigned(c,true));
            ok(Rules.current().loaded&&Rules.current().advertisingActive());
            ok(Rules.current().protection==SecurityRulePublication.Protection.DISABLED);
            ok(Rules.current().blocked("ads.test"));
            int opens=c.assetOpens;
            SecurityRulePublication.State before=Rules.current();
            ok(!Rules.usesSignedAdvertising(c));
            ok(Rules.maintainSigned(c,false));
            ok(c.assetOpens==opens&&Rules.current()==before);
            System.out.printf("RulesPrestart cold maintenance: %d assertions OK%n",checks);
        }finally{try(var files=Files.walk(directory)){for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);}}
    }
    /** Inject a test-configured runtime via reflection only in the host harness.
     * Production bootstrap remains offline and has no advertising trust configured. */
    private static void signedReload(String assets)throws Exception{
        Path directory=Files.createTempDirectory("rules-signed-reload-");
        try{
            LocalContext c=new LocalContext(directory,Path.of(assets));
            String legacy="legacy.test\n@@||signed.test^\n";
            Path old=directory.resolve("rules.txt");Files.writeString(old,legacy);
            c.prefs.edit().putString("exceptions","local.test").commit();
            c.prefs.edit().putString("security_exceptions","security-allowed.test").commit();
            java.security.KeyPairGenerator gen=java.security.KeyPairGenerator.getInstance("RSA");gen.initialize(2048);
            java.security.KeyPair sk=gen.generateKeyPair(),ak=gen.generateKeyPair();
            byte[] body="signed.test\nlocal.test\n".getBytes(StandardCharsets.US_ASCII);
            byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(body);
            long now=1000000,expiry=now+86400000;
            java.security.Signature signer=java.security.Signature.getInstance("SHA256withRSA");signer.initSign(ak.getPrivate());
            signer.update(SecurityFeedManifest.canonical(SecurityFeedManifest.Family.ADVERTISING,"synthetic",1,expiry,body.length,hash));
            byte[] envelope=SecurityManifestWire.encode(SecurityFeedManifest.Family.ADVERTISING,"synthetic",1,expiry,body.length,hash,signer.sign());
            RuleRuntime target=new RuleRuntime(Files.createDirectory(directory.resolve("signed")),"synthetic","https://security.example/list",sk.getPublic(),()->now,
                (url,m)->{throw new AssertionError("unexpected security download");},null,
                "synthetic","https://ads.example/list",ak.getPublic(),(url,m)->body,"https://ads.example/manifest");
            java.lang.reflect.Field runtime=Rules.class.getDeclaredField("runtime"),initialized=Rules.class.getDeclaredField("experimentalInitialized");
            runtime.setAccessible(true);initialized.setAccessible(true);runtime.set(null,target);initialized.setBoolean(null,true);
            c.failAssets=true; // No bundled unsigned data may be read.
            Rules.load(c);
            ok(Rules.current().loaded&&!Rules.current().advertisingActive()&&c.assetOpens==0);
            ok(!Rules.current().blocked("legacy.test")&&!Rules.current().blocked("ads.test"));
            ok(Rules.usesSignedAdvertising(c));
            target.renewAdvertising(true,(family,url)->envelope);
            ok(Rules.current().advertisingActive()&&Rules.current().blocked("signed.test"));
            ok(!Rules.current().blocked("local.test"));
            Rules.load(c);
            ok(Rules.current().advertisingActive()&&Rules.current().blocked("signed.test"));
            ok(!Rules.current().blocked("local.test")&&!Rules.current().blocked("legacy.test"));
            reject(()->Rules.refresh(c));
            try(RuleStaging staged=new RuleStaging(c.getCacheDir())){
                staged.receive(new ByteArrayInputStream("unsigned.test\n".getBytes(StandardCharsets.US_ASCII)));
                reject(()->Rules.publishRefresh(c,staged));
            }
            ok(Files.readString(old).equals(legacy)&&c.assetOpens==0&&Rules.current().blocked("signed.test"));
            ok(!Rules.current().blocked("unsigned.test"));
            System.out.printf("RulesPrestart signed reload: %d assertions OK%n",checks);
        }finally{try(var files=Files.walk(directory)){for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);}}
    }
    public static void main(String[] args)throws Exception{
        if(args[1].equals("cold-maintenance")){coldMaintenance(args[0]);return;}
        if(args[1].equals("signed-reload")){signedReload(args[0]);return;}
        if(args[1].equals("persisted")){persisted(args[0],args[2]);return;}
        boolean refresh=args[1].equals("refresh"),security=Boolean.parseBoolean(args[2]),ads=Boolean.parseBoolean(args[3]);
        Path directory=Files.createTempDirectory("rules-prestart-");
        try{
            LocalContext c=new LocalContext(directory,Path.of(args[0]));
            SecurityRulePublication.State initial=Rules.current();
            ok(!initial.loaded);
            Rules.ChoiceView uninitialized=Rules.choiceView(c);
            ok(uninitialized.stable&&!uninitialized.available()&&uninitialized.completedPublication==0);
            String initialReport=uninitialized.reportText(true);
            ok(initialReport.contains("Cyberprotection DNS (index) : non chargé")&&initialReport.contains("Filtrage publicitaire (index) : non chargé"));
            ok(initialReport.contains("Concordance des choix (configuration) : non évaluée")&&!initialReport.contains("Actif selon l’état du tunnel."));
            c.failStorage=true;
            IOException unconfirmed=reject(()->Rules.setSecurityRequested(c,!security));
            c.failStorage=false;
            ok(!(unconfirmed instanceof SecurityChoiceCommand.ApplicationFailure));
            ok(Rules.current()==initial&&c.assetOpens==0&&Rules.securityRequested(c));
            c.prefs.edit().putBoolean("experimental_security_enabled",true).commit();
            c.prefs.duringCommit=()->{
                Rules.ChoiceView during=Rules.choiceView(c);
                ok(!during.stable&&during.completedPublication==-1);
                ok(!during.securityMismatch()&&!during.advertisingMismatch());
                ok(during.reportText(false).contains("observation transitoire"));
            };
            Rules.setSecurityRequested(c,security);
            Thread.currentThread().interrupt();
            try{reject(()->Rules.setAdvertisingRequested(c,!ads));}finally{Thread.interrupted();}
            ok(Rules.advertisingRequested(c));
            Rules.setAdvertisingRequested(c,ads);
            ok(Rules.securityRequested(c)==security&&Rules.advertisingRequested(c)==ads);
            c.failStorage=true; // Atomic publication cannot create its temporary file.
            reject(()->Rules.setSecurityRequested(c,!security));
            c.failStorage=false;
            ok(Rules.securityRequested(c)==security&&Rules.advertisingRequested(c)==ads);
            c.prefs.edit().putBoolean("experimental_advertising_enabled",ads).commit();
            c.prefs.failedWrites=1;
            reject(()->Rules.setAdvertisingRequested(c,!ads));
            // Legacy removal failed after the previous selection was published.
            ok(new ProtectionPreferenceFile(directory.resolve("protection-experimental_advertising_enabled")).read("!ads","true").equals(Boolean.toString(ads)));
            ok(Rules.securityRequested(c)==security&&Rules.advertisingRequested(c)==ads);
            ok(Rules.current()==initial&&c.assetOpens==0);
            Rules.saveExceptions(c,"allowed.test");
            c.failAssets=true;
            reject(()->publish(c,refresh));
            ok(Rules.current()==initial&&Rules.exceptionsPending());
            c.failAssets=false;
            c.duringAssetOpen=()->{
                Rules.ChoiceView during=Rules.choiceView(c);
                ok(!during.stable&&during.completedPublication==-1);
                ok(!during.securityMismatch()&&!during.advertisingMismatch());
            };
            publish(c,refresh);
            SecurityRulePublication.State actual=Rules.current();
            ok(actual.loaded&&actual.downloaded==refresh);
            ok(actual.advertisingEnabled==ads&&actual.blocked("ads.test")==ads);
            ok(!actual.blocked("allowed.test")&&!Rules.exceptionsPending());
            ok(actual.blocked("refresh.test")== (refresh&&ads));
            ok(security?actual.protection==SecurityRulePublication.Protection.ACTIVE||actual.protection==SecurityRulePublication.Protection.UNAVAILABLE:actual.protection==SecurityRulePublication.Protection.DISABLED);
            Rules.ChoiceView first=Rules.choiceView(c);
            ok(first.stable&&first.available()&&first.completedPublication==1&&first.actual==actual);
            ok(!first.securityMismatch()&&!first.advertisingMismatch());
            String offline=first.reportText(false), online=first.reportText(true);
            ok(offline.contains("Choix demandé — cyberprotection : "+(security?"activée":"désactivée")));
            ok(offline.contains("Choix demandé — filtre publicitaire : "+(ads?"activé":"désactivé")));
            ok(offline.contains("Concordance des choix (configuration) : choix pris en compte"));
            ok(offline.contains("Filtre publicitaire (état observé) : "+(ads?"Configuré. Activité non confirmée.":"Désactivé.")));
            ok(online.contains("Filtre publicitaire (état observé) : "+(ads?"Actif selon l’état du tunnel.":"Désactivé.")));
            ok(offline.contains("Cyberprotection (état observé) : "+actual.homeProtectionText(false)));
            ok(online.contains("Cyberprotection (état observé) : "+actual.homeProtectionText(true)));
            ok(!offline.contains("ads.test")&&!online.contains("allowed.test"));
            c.failStorage=true;
            IOException adUnconfirmed=reject(()->Rules.setAdvertisingRequested(c,!ads));
            c.failStorage=false;
            ok(!(adUnconfirmed instanceof SecurityChoiceCommand.ApplicationFailure));
            ok(Rules.current()==actual&&Rules.advertisingRequested(c)==ads);
            Rules.setAdvertisingRequested(c,!ads);
            ok(Rules.current().advertisingEnabled!=ads&&Rules.current().blocked("ads.test")!=ads);
            ok(!Rules.current().blocked("allowed.test"));
            // Simulate cancellation after durable preference write, before the runtime toggle.
            SecurityRulePublication.State before=Rules.current();
            c.prefs.edit().putBoolean("experimental_advertising_enabled",!ads).commit();
            c.prefs.interruptAfterCommit=true;
            IOException adInterrupted;
            try{adInterrupted=reject(()->Rules.setAdvertisingRequested(c,ads));ok(Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
            ok(adInterrupted instanceof SecurityChoiceCommand.ApplicationFailure);
            ok(((SecurityChoiceCommand.ApplicationFailure)adInterrupted).publication==first.completedPublication);
            SecurityChoiceCommand.Failure adFailure=new SecurityChoiceCommand.Failure(ads,adInterrupted);
            ok(Rules.advertisingRequested(c)==ads&&Rules.current()==before);
            c.prefs.edit().putBoolean("experimental_security_enabled",security).commit();
            c.prefs.interruptAfterCommit=true;
            IOException securityInterrupted;
            try{securityInterrupted=reject(()->Rules.setSecurityRequested(c,!security));ok(Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
            ok(securityInterrupted instanceof SecurityChoiceCommand.ApplicationFailure);
            ok(((SecurityChoiceCommand.ApplicationFailure)securityInterrupted).publication==first.completedPublication);
            SecurityChoiceCommand.Failure securityFailure=new SecurityChoiceCommand.Failure(!security,securityInterrupted);
            ok(Rules.securityRequested(c)!=security&&Rules.current()==before);
            Rules.ChoiceView mismatch=Rules.choiceView(c);
            ok(mismatch.stable&&mismatch.securityMismatch()&&mismatch.advertisingMismatch());
            ok(mismatch.reportText(false).contains("Écart cyberprotection : oui | écart publicitaire : oui"));
            ok(adFailure.unresolved(mismatch.available(),mismatch.advertisingRequested,mismatch.actual.advertisingEnabled,mismatch.completedPublication));
            ok(securityFailure.unresolved(mismatch.available(),mismatch.securityRequested,mismatch.securityConfigured(),mismatch.completedPublication));
            c.failAssets=true;
            reject(()->publish(c,refresh));
            ok(Rules.current()==before);
            Rules.ChoiceView failedRebuild=Rules.choiceView(c);
            ok(failedRebuild.stable&&failedRebuild.completedPublication==first.completedPublication);
            ok(securityFailure.unresolved(failedRebuild.available(),failedRebuild.securityRequested,failedRebuild.securityConfigured(),failedRebuild.completedPublication));
            c.failAssets=false;
            publish(c,refresh);
            actual=Rules.current();
            ok(actual.advertisingEnabled==ads&&actual.blocked("ads.test")==ads);
            ok(!actual.blocked("allowed.test"));
            ok(!security?actual.protection==SecurityRulePublication.Protection.ACTIVE||actual.protection==SecurityRulePublication.Protection.UNAVAILABLE:actual.protection==SecurityRulePublication.Protection.DISABLED);
            Rules.ChoiceView converged=Rules.choiceView(c);
            ok(converged.stable&&converged.completedPublication==first.completedPublication+1&&converged.actual==actual);
            ok(!converged.securityMismatch()&&!converged.advertisingMismatch());
            ok(!adFailure.unresolved(converged.available(),converged.advertisingRequested,actual.advertisingEnabled,converged.completedPublication));
            ok(!securityFailure.unresolved(converged.available(),converged.securityRequested,converged.securityConfigured(),converged.completedPublication));
            ok(converged.reportText(false).contains("Écart cyberprotection : non | écart publicitaire : non"));
            ok(converged.reportText(false).contains("Cyberprotection (état observé) : "+actual.homeProtectionText(false)));
            Rules.setAdvertisingRequested(c,!ads);
            ok(Rules.current().advertisingEnabled!=ads);
            Rules.setSecurityRequested(c,security);
            ok(security?Rules.current().protection!=SecurityRulePublication.Protection.DISABLED:Rules.current().protection==SecurityRulePublication.Protection.DISABLED);
            // Confirmed security exceptions survive full loads/refreshes, never become
            // advertising exceptions, and are not applied by a failed preference write.
            Set<String> feed=SecurityDomainFeed.read(Files.newInputStream(c.assets.resolve("experimental-domains.txt")));
            String threat=feed.iterator().next();
            Rules.setSecurityRequested(c,true);Rules.setAdvertisingRequested(c,true);
            boolean fresh=Rules.current().protection==SecurityRulePublication.Protection.ACTIVE;
            if(fresh)ok(Rules.current().decision(threat)==FilterIndex.Decision.SECURITY);
            ok(Rules.securityExceptionSet(" EXAMPLE.test.,example.test;next.test ").equals(Set.of("example.test","next.test")));
            ok(Rules.securityExceptionSet("valid.test https://invalid.test").isEmpty());
            ok(Rules.securityExceptionSet("x".repeat(ExceptionInput.MAX_CHARS+1)).isEmpty());
            ok(Rules.securityExceptionsRequested(c).isEmpty());
            reject(()->Rules.setSecurityExceptions(c,"","https://invalid.test"));
            ok(Rules.securityExceptionsRequested(c).isEmpty());
            Rules.setSecurityExceptions(c,"",threat+"\nads.test");
            ok(Rules.securityExceptionsRequested(c).equals(threat+"\nads.test"));
            ok(!Rules.securityExceptionsPending()&&!Rules.securityExceptionsWriteFailed());
            ok(Rules.current().decision("ads.test")==FilterIndex.Decision.ADVERTISING);
            if(fresh){ok(Rules.current().decision(threat)!=FilterIndex.Decision.SECURITY);ok(Rules.current().index.hasSecurityExceptions());}
            publish(c,refresh);
            if(fresh)ok(Rules.current().decision(threat)!=FilterIndex.Decision.SECURITY);
            ok(Rules.current().decision("ads.test")==FilterIndex.Decision.ADVERTISING);
            Rules.setSecurityRequested(c,false);Rules.setSecurityRequested(c,true);
            if(fresh)ok(Rules.current().decision(threat)!=FilterIndex.Decision.SECURITY);
            ok(Rules.current().decision("ads.test")==FilterIndex.Decision.ADVERTISING);
            reject(()->Rules.setSecurityExceptions(c,"","stale.test"));
            ok(Rules.securityExceptionsRequested(c).equals(threat+"\nads.test"));
            c.failStorage=true;
            reject(()->Rules.setSecurityExceptions(c,threat+"\nads.test",""));
            c.failStorage=false;
            ok(Rules.securityExceptionsWriteFailed()&&Rules.securityExceptionsRequested(c).equals(threat+"\nads.test"));
            ok(new ProtectionPreferenceFile(directory.resolve("protection-security_exceptions")).read("","!").equals(threat+"\nads.test"));
            publish(c,refresh);
            ok(Rules.securityExceptionsWriteFailed());
            if(fresh)ok(Rules.current().decision(threat)!=FilterIndex.Decision.SECURITY);
            c.failAssets=true;
            reject(()->Rules.setSecurityExceptions(c,threat+"\nads.test",""));
            ok(Rules.securityExceptionsPending()&&!Rules.securityExceptionsWriteFailed()&&Rules.securityExceptionsRequested(c).isEmpty());
            c.failAssets=false;publish(c,refresh);
            ok(!Rules.securityExceptionsPending()&&!Rules.securityExceptionsWriteFailed());
            if(fresh){ok(Rules.current().decision(threat)==FilterIndex.Decision.SECURITY);ok(!Rules.current().index.hasSecurityExceptions());}
            ok(Rules.current().decision("ads.test")==FilterIndex.Decision.ADVERTISING);
            System.out.printf("RulesPrestart %s security=%s ads=%s: %d assertions OK%n",args[1],security,ads,checks);
        }finally{try(var files=Files.walk(directory)){for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);}}
    }
}
