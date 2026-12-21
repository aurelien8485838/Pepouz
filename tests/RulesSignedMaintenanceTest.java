package fr.bloquepub.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetManager;
import java.io.*;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.*;

/** Actual Rules orchestration and RuleRuntime, private preference/API doubles, synthetic transport. */
public final class RulesSignedMaintenanceTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("signed maintenance "+(checks+1));checks++;}
    private static final String SC="signed_security_checked",AC="signed_advertising_checked";
    private static final String SU="https://security.example/list",AU="https://ads.example/list",
            SM="https://security.example/manifest",AM="https://ads.example/manifest";
    private static final byte[] SEC="malware.example\n".getBytes(StandardCharsets.US_ASCII),
            ADS="ads.example\n".getBytes(StandardCharsets.US_ASCII);
    private static final SecurityFeedManifest.Family S=SecurityFeedManifest.Family.SECURITY,A=SecurityFeedManifest.Family.ADVERTISING;
    private static final class Preferences implements SharedPreferences {
        final Map<String,Object> map=new HashMap<>();
        String failKey;
        int commits,reads,errorWrites;
        private boolean errorKey(String k){return k.equals(SC+"_error")||k.equals(AC+"_error");}
        public String getString(String k,String d){
            if(!errorKey(k))throw new AssertionError("unexpected string read");
            reads++;return (String)map.getOrDefault(k,d);
        }
        public long getLong(String k,long d){reads++;return (Long)map.getOrDefault(k,d);}
        public boolean getBoolean(String k,boolean d){reads++;return (Boolean)map.getOrDefault(k,d);}
        public boolean contains(String k){return map.containsKey(k);}
        public Editor edit(){return new Editor(){
            final Map<String,Object> pending=new HashMap<>();
            public Editor putString(String k,String v){
                boolean trigger=Set.of(SC+"_trigger",AC+"_trigger").contains(k)&&Set.of("manual","scheduled").contains(v);
                boolean failure=errorKey(k)&&v.equals("Vérification non aboutie. Nouvelle tentative prévue.");
                if(!trigger&&!failure)throw new AssertionError("unexpected string write");
                pending.put(k,v);return this;
            }
            public Editor putBoolean(String k,boolean v){throw new AssertionError("unexpected boolean write");}
            public Editor putLong(String k,long v){if(!Set.of(SC,AC,SC+"_sequence",AC+"_sequence").contains(k))throw new AssertionError("unexpected long write");pending.put(k,v);return this;}
            public Editor remove(String k){
                if(!errorKey(k))throw new AssertionError("unexpected remove");
                pending.put(k,null);return this;
            }
            public boolean commit(){
                // A receipt must update one family atomically; failure status alone may never stamp success.
                String family=pending.containsKey(SC)?SC:AC;
                if(!pending.keySet().equals(Set.of(family,family+"_sequence",family+"_trigger",family+"_error"))
                        ||pending.get(family+"_error")!=null)throw new AssertionError("unexpected receipt transaction");
                commits++;if(failKey!=null&&pending.containsKey(failKey))return false;
                pending.forEach((k,v)->{if(v==null)map.remove(k);else map.put(k,v);});return true;
            }
            public void apply(){
                if(pending.size()!=1||!errorKey(pending.keySet().iterator().next())||pending.containsValue(null))
                    throw new AssertionError("unconfirmed stamp write");
                errorWrites++;map.putAll(pending);
            }
        };}
    }
    private static final class Local extends Context {
        final Preferences prefs=new Preferences();
        Path directory;
        public SharedPreferences getSharedPreferences(String name,int mode){ok(name.equals("bp")&&mode==0);return prefs;}
        public File getNoBackupFilesDir(){return directory.toFile();}
        public File getFilesDir(){throw new AssertionError("unexpected directory");}
        public File getCacheDir(){throw new AssertionError("unexpected cache");}
        public AssetManager getAssets(){throw new AssertionError("unexpected asset read");}
    }
    private static byte[] envelope(KeyPair key,SecurityFeedManifest.Family family,long sequence,long expires,byte[] body)throws Exception{
        byte[] digest=MessageDigest.getInstance("SHA-256").digest(body);
        Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());
        signer.update(SecurityFeedManifest.canonical(family,"synthetic",sequence,expires,body.length,digest));
        return SecurityManifestWire.encode(family,"synthetic",sequence,expires,body.length,digest,signer.sign());
    }
    public static void main(String[] args)throws Exception{
        Local c=new Local();
        AtomicLong clock=new AtomicLong(10000000);
        AtomicInteger sManifest=new AtomicInteger(),aManifest=new AtomicInteger(),sBody=new AtomicInteger(),aBody=new AtomicInteger();
        RuleRuntime.ManifestDownload forbidden=(family,u)->{throw new AssertionError("unexpected network: "+u);};
        // The current offline runtime and the unconfigured placeholder must not touch the network or scheduling metadata.
        ok(Rules.maintainSigned(c,new RuleRuntime(),true,forbidden,clock::get));
        ok(c.prefs.reads==0&&c.prefs.commits==0&&c.prefs.map.isEmpty());
        Path dir=Files.createTempDirectory("signed-maintenance-");
        c.directory=dir;
        try{
            KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);
            KeyPair sk=generator.generateKeyPair(),ak=generator.generateKeyPair();
            long initial=clock.get(),period=RefreshPlan.FILTER_PERIOD_MS;
            long sExpiry=initial+5*period,aExpiry=initial+3*period;
            AtomicReference<byte[]> se=new AtomicReference<>(envelope(sk,S,1,sExpiry,SEC)),
                    ae=new AtomicReference<>(envelope(ak,A,1,aExpiry,ADS));
            RuleRuntime target=new RuleRuntime(dir,"synthetic",SU,sk.getPublic(),clock::get,
                    (u,m)->{ok(u.equals(SU));sBody.incrementAndGet();return SEC;},SM,
                    "synthetic",AU,ak.getPublic(),(u,m)->{ok(u.equals(AU));aBody.incrementAndGet();return ADS;},AM);
            ok(target.usesSignedAdvertising()&&target.hasRenewalEndpoint(S)&&target.hasRenewalEndpoint(A));
            for(var family:SecurityFeedManifest.Family.values()){
                try{target.downloadConfiguredManifest(family,family==S?AM:SM);throw new AssertionError("cross-family network");}
                catch(IOException expected){ok(true);}
            }
            try{new RuleRuntime().downloadConfiguredManifest(S,SM);throw new AssertionError("unconfigured network");}
            catch(IOException expected){ok(true);}
            try{target.downloadConfiguredManifest(null,SM);throw new AssertionError("missing family network");}
            catch(IOException expected){ok(true);}
            ok(!Rules.maintainSigned(c,target,false,forbidden,clock::get)); // no baseline, no request
            ok(c.prefs.commits==0&&c.prefs.errorWrites==2);
            ok(c.prefs.map.containsKey(SC+"_error")&&c.prefs.map.containsKey(AC+"_error"));
            target.replaceBase(Set.of(),Set.of(),Set.of(),false,()->{},true,true);
            RuleRuntime.ManifestDownload fetch=(family,u)->{
                byte[] wire;
                if(u.equals(SM)){ok(family==S);sManifest.incrementAndGet();wire=se.get();}
                else if(u.equals(AM)){ok(family==A);aManifest.incrementAndGet();wire=ae.get();}
                else throw new AssertionError("unapproved endpoint");
                // Exercise the real transport decoder, not a bypass returning raw wire bytes.
                SecurityFeedTransportTest.Fake response=new SecurityFeedTransportTest.Fake(wire);
                try{return SecurityFeedTransport.receiveManifest(family,response,new Net.Budget(1000));}
                finally{ok(response.closes==1&&response.disconnects==1);}
            };
            // A recent metadata stamp cannot suppress recovery when no effective signed list exists.
            c.prefs.map.put(SC,initial);c.prefs.map.put(AC,initial);
            ok(Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(sManifest.get()==1&&aManifest.get()==1&&sBody.get()==1&&aBody.get()==1);
            ok(target.current().blocked("malware.example")&&target.current().blocked("ads.example"));
            ok(c.prefs.commits==2&&c.prefs.map.get(SC).equals(initial)&&c.prefs.map.get(AC).equals(initial));
            ok(c.prefs.map.get(SC+"_sequence").equals(1L)&&c.prefs.map.get(AC+"_sequence").equals(1L));
            ok(c.prefs.map.get(SC+"_trigger").equals("scheduled")&&c.prefs.map.get(AC+"_trigger").equals("scheduled"));
            ok(!c.prefs.map.containsKey(SC+"_error")&&!c.prefs.map.containsKey(AC+"_error"));
            SecurityRulePublication.State both=target.current();
            clock.incrementAndGet();ok(Rules.maintainSigned(c,target,false,forbidden,clock::get));
            ok(c.prefs.commits==2&&target.current()==both);
            // Manual verification bypasses overlap coalescing but preserves the effective generation and bodies.
            ok(Rules.maintainSigned(c,target,true,fetch,clock::get));
            ok(sManifest.get()==2&&aManifest.get()==2&&sBody.get()==1&&aBody.get()==1&&target.current()==both);
            ok(c.prefs.map.get(SC+"_trigger").equals("manual")&&c.prefs.map.get(AC+"_trigger").equals("manual"));
            long oldSecurity=(Long)c.prefs.map.get(SC);
            clock.set(initial+period);
            ok(!Rules.maintainSigned(c,target,false,(family,u)->{if(u.equals(SM))throw new SocketTimeoutException("synthetic timeout");return fetch.fetch(family,u);},clock::get));
            ok(!Thread.currentThread().isInterrupted()&&c.prefs.map.get(SC).equals(oldSecurity)&&c.prefs.map.get(AC).equals(clock.get()));
            ok(aManifest.get()==3&&target.current()==both);
            ok(c.prefs.map.containsKey(SC+"_error")&&!c.prefs.map.containsKey(AC+"_error"));
            // Retry verifies only the failed family; the other recent success is coalesced.
            ok(Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(sManifest.get()==3&&aManifest.get()==3&&sBody.get()==1&&aBody.get()==1);
            ok(!c.prefs.map.containsKey(SC+"_error"));
            // Near expiration, a recent ad stamp does not suppress verification. Unchanged is not an extension of validity.
            clock.set(aExpiry-RefreshPlan.EXPIRY_MARGIN_MS);c.prefs.map.put(SC,clock.get());c.prefs.map.put(AC,clock.get());
            ok(Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(sManifest.get()==3&&aManifest.get()==4&&target.current()==both);
            clock.set(aExpiry);c.prefs.map.put(SC,clock.get());c.prefs.map.put(AC,clock.get());
            ok(!Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(aManifest.get()==5&&target.current().manifest!=null&&target.current().advertisingManifest==null);
            ok(target.current().blocked("malware.example")&&!target.current().blocked("ads.example"));
            ok(c.prefs.map.containsKey(AC+"_error"));
            ae.set(envelope(ak,A,2,clock.get()+2*period,ADS));
            ok(Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(aManifest.get()==6&&aBody.get()==2&&target.current().blocked("ads.example"));
            ok(c.prefs.map.get(AC+"_sequence").equals(2L)&&c.prefs.map.get(AC+"_trigger").equals("scheduled"));
            ok(!c.prefs.map.containsKey(AC+"_error"));
            // A disabled requested layer has no automatic network traffic, even in manual maintenance.
            Rules.setSecurityRequested(c,false);
            ok(Rules.maintainSigned(c,target,true,(family,u)->{ok(u.equals(AM));return fetch.fetch(family,u);},clock::get));
            ok(sManifest.get()==3&&aManifest.get()==7);
            Rules.setSecurityRequested(c,true);
            target.setSecurityEnabled(false);
            ok(!Rules.maintainSigned(c,target,true,(family,u)->{ok(u.equals(AM));return fetch.fetch(family,u);},clock::get));
            ok(sManifest.get()==3&&aManifest.get()==8);
            target.setSecurityEnabled(true);
            // Cancellation (including a cleared interrupt flag) stops the batch and never stamps success.
            int commits=c.prefs.commits,errorWrites=c.prefs.errorWrites;
            try{
                ok(!Rules.maintainSigned(c,target,true,(family,u)->{ok(u.equals(SM));throw new InterruptedIOException("cancelled");},clock::get));
                ok(Thread.currentThread().isInterrupted()&&c.prefs.commits==commits&&c.prefs.errorWrites==errorWrites&&aManifest.get()==8);
            }finally{Thread.interrupted();}
            // Invalid timestamp type does not disable a family; a failed write is reported, not trusted.
            c.prefs.map.put(SC,"wrong-type");c.prefs.failKey=SC;
            ok(!Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(sManifest.get()==4&&aManifest.get()==8&&c.prefs.map.get(SC).equals("wrong-type"));
            ok(c.prefs.map.containsKey(SC+"_error"));
            c.prefs.failKey=null;
            ok(Rules.maintainSigned(c,target,false,fetch,clock::get));
            ok(sManifest.get()==5&&c.prefs.map.get(SC).equals(clock.get()));
            ok(!c.prefs.map.containsKey(SC+"_error"));
            // Bad signature in security does not roll back either effective index or block the ad check.
            se.set(envelope(ak,S,2,clock.get()+period,SEC));
            SecurityRulePublication.State finalState=target.current();
            ok(!Rules.maintainSigned(c,target,true,fetch,clock::get));
            ok(target.current()==finalState&&sManifest.get()==6&&aManifest.get()==9);
            ok(c.prefs.map.keySet().equals(Set.of(SC,AC,SC+"_sequence",AC+"_sequence",SC+"_trigger",AC+"_trigger",SC+"_error")));
            ok(c.prefs.map.get(SC+"_sequence").equals(1L)&&c.prefs.map.get(AC+"_sequence").equals(2L));
            ok(c.prefs.map.get(AC+"_trigger").equals("manual")&&c.prefs.map.get(SC+"_trigger").equals("scheduled"));
            // Hourly security-only run must not fetch Ads, regardless of Ads freshness.
            int adsBefore=aManifest.get();
            se.set(envelope(sk,S,2,clock.get()+period,SEC));
            clock.addAndGet(RefreshPlan.SECURITY_PERIOD_MS);
            ok(Rules.maintainSigned(c,target,false,(family,u)->{ok(family==S);return fetch.fetch(family,u);},clock::get,S));
            ok(aManifest.get()==adsBefore&&target.current().manifest.sequence()==2L);
            ok(!c.prefs.map.containsKey(SC+"_error"));
            // A recent successful Ads check followed by a failed manual check must
            // bypass overlap coalescing. Keep the receipt and effective index intact.
            ok(Rules.maintainSigned(c,target,true,fetch,clock::get,A));
            long recent=(Long)c.prefs.map.get(AC);
            int beforeRetry=aManifest.get(),bodies=aBody.get();
            SecurityRulePublication.State beforeFailure=target.current();
            ok(!Rules.maintainSigned(c,target,true,(family,u)->{ok(family==A);throw new IOException("synthetic outage");},clock::get,A));
            ok(c.prefs.map.get(AC).equals(recent)&&c.prefs.map.containsKey(AC+"_error")&&target.current()==beforeFailure);
            clock.incrementAndGet();
            ok(Rules.maintainSigned(c,target,false,fetch,clock::get,A));
            ok(aManifest.get()==beforeRetry+1&&aBody.get()==bodies);
            ok(c.prefs.map.get(AC).equals(clock.get())&&!c.prefs.map.containsKey(AC+"_error")&&target.current()==beforeFailure);
            System.out.println("RulesSignedMaintenance: "+checks+" assertions OK");
        }finally{try(var files=Files.walk(dir)){for(Path p:(Iterable<Path>)files.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);}}
    }
}
