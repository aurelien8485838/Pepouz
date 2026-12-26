package fr.pepouz.app;
import android.content.Context;
import android.util.AtomicFile;
import java.io.*;
import java.util.*;

final class Rules {
    static final String URL="https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt";
    // Isolated offline candidate; never use this build for distribution.
    private static volatile RuleRuntime runtime=new RuleRuntime();
    private static boolean experimentalInitialized;
    // Only successful full publications advance this process-local proof. Saturate rather
    // than wrap: at exhaustion recovery messages remain conservatively unconfirmed.
    private static volatile long completedPublication;
    // Odd while a synchronized writer changes preferences or rules. Readers never wait on
    // this sequence; equality plus even parity detects overlap, including a complete write.
    private static volatile long choiceEpoch;
    private static void publicationCompleted(){if(completedPublication<Long.MAX_VALUE)completedPublication++;}
    static final class ChoiceView {
        final SecurityRulePublication.State actual;
        final boolean securityRequested,advertisingRequested;
        final long completedPublication;
        final boolean stable;
        ChoiceView(SecurityRulePublication.State actual,boolean securityRequested,boolean advertisingRequested,long completedPublication,boolean stable){
            this.actual=actual;this.securityRequested=securityRequested;this.advertisingRequested=advertisingRequested;
            this.completedPublication=completedPublication;this.stable=stable;
        }
        boolean available(){return actual.loaded&&actual.protection!=SecurityRulePublication.Protection.NOT_CONFIGURED;}
        // This is the configured choice, not proof that a fresh security list is active.
        boolean securityConfigured(){return actual.protection!=SecurityRulePublication.Protection.DISABLED;}
        boolean securityMismatch(){return stable&&available()&&securityRequested!=securityConfigured();}
        boolean advertisingMismatch(){return stable&&available()&&advertisingRequested!=actual.advertisingEnabled;}
        /** Full text report/ZIP only: current observation, not historical campaign results. */
        String reportText(boolean tunnelReady){
            StringBuilder b=new StringBuilder("ÉTAT DES FILTRES À LA PRÉPARATION DU RAPPORT (observations successives)\n");
            b.append("Choix demandé — cyberprotection : ").append(securityRequested?"activée":"désactivée").append('\n');
            b.append("Choix demandé — filtre publicitaire : ").append(advertisingRequested?"activé":"désactivé").append('\n');
            b.append("Cyberprotection DNS (index) : ").append(actual.loaded?actual.protectionText():"non chargé").append('\n');
            b.append("Filtrage publicitaire (index) : ").append(!actual.loaded?"non chargé":actual.advertisingProtection.description()).append('\n');
            b.append("Cyberprotection (état observé) : ").append(actual.loaded?actual.homeProtectionText(tunnelReady):"Non chargée.").append('\n');
            b.append("Filtre publicitaire (état observé) : ").append(!actual.loaded?"Non chargé.":!actual.advertisingEnabled?"Désactivé.":!actual.advertisingActive()?"Indisponible.":tunnelReady?"Actif selon l’état du tunnel.":"Configuré. Activité non confirmée.").append('\n');
            b.append("Concordance des choix (configuration) : ").append(!stable?"non évaluée : modification en cours ou observation transitoire":!available()?"non évaluée":securityMismatch()||advertisingMismatch()?"écart détecté":"choix pris en compte").append('\n');
            if(stable&&available())b.append("Écart cyberprotection : ").append(securityMismatch()?"oui":"non").append(" | écart publicitaire : ").append(advertisingMismatch()?"oui":"non").append('\n');
            b.append("Une configuration ou un index chargé ne prouve pas le passage effectif du trafic dans le tunnel.\n");
            return b.toString();
        }
    }
    /** Observation for UI/report only; never take the Rules writer lock.
     * If a writer overlaps sampling, do not assert agreement or use a recovery proof. */
    static ChoiceView choiceView(Context c){
        long epoch=choiceEpoch, publication=completedPublication;
        SecurityRulePublication.State actual=current();
        boolean security=securityRequested(c), advertising=advertisingRequested(c);
        boolean stable=(epoch&1L)==0&&epoch==choiceEpoch;
        return new ChoiceView(actual,security,advertising,stable?publication:-1,stable);
    }
    static SecurityRulePublication.State current(){return runtime.current();}
    // Debug recipe exercises the real signed renewal coordinator with synthetic HTTPS manifests.
    // No production trust or HTTPS behavior is changed.
    static void renewAdsRecipe(Context c,boolean corrupt,RuleRuntime.ManifestDownload valid)throws IOException{
        if(!BuildConfig.DEBUG||!BuildConfig.VPN_RECIPE_ROUTE||SignedFeedBootstrap.configured())
            throw new IOException("Recipe disabled");
        runtime.renewAdvertising(true,(family,endpoint)->{
            String revision=new String(ExperimentalFeedBootstrap.read(name->c.getAssets().open(name),
                    "recipe-ads-revision.txt",40),java.nio.charset.StandardCharsets.US_ASCII);
            if(family!=SecurityFeedManifest.Family.ADVERTISING||!revision.matches("[0-9a-f]{40}")||
                    !("https://raw.githubusercontent.com/"+BuildConfig.RECIPE_REPOSITORY+"/"+revision+"/tests/fixtures/j3-ads-rejected.manifest").equals(endpoint))
                throw new IOException("Unexpected recipe manifest route");
            if(corrupt){
                byte[] remote=SecurityFeedTransport.downloadManifest(family,endpoint,endpoint);
                SecurityManifestWire.Declaration received=SecurityManifestWire.decode(family,remote);
                if(received.sequence!=3L||received.expires!=1L||!received.source.equals("j2-recipe-ads"))
                    throw new IOException("Unexpected remote rejection fixture");
                android.util.Log.i("PepouzVpnLifecycle","ADS_REMOTE_ENVELOPE_RECEIVED");
                // Refresh only the synthetic declaration's expiry. Keep its remote signature
                // intact: the coordinator must now reject the fresh, increasing record cryptographically.
                return SecurityManifestWire.encode(family,received.source,received.sequence,
                        System.currentTimeMillis()+3600000L,received.length,received.digest(),received.signature());
            }
            byte[] envelope=valid.fetch(family,endpoint);
            android.util.Log.i("PepouzVpnLifecycle","ADS_TLS_SIGNED_ENVELOPE_RECEIVED");
            return envelope;
        });
    }
    private static final ExceptionInput.Revision exceptionRevision=new ExceptionInput.Revision();
    static Object saveExceptions(Context c,String raw){
        synchronized(exceptionRevision){
            c.getSharedPreferences("bp",0).edit().putString("exceptions",raw).apply();
            return exceptionRevision.saved();
        }
    }
    static boolean exceptionsPending(){return exceptionRevision.pending();}
    static boolean isCurrentExceptionEdit(Object edit){return exceptionRevision.isCurrent(edit);}
    static Object currentExceptionEdit(){return exceptionRevision.current();}
    private static final String SECURITY_EXCEPTIONS="security_exceptions";
    private static volatile String confirmedSecurityExceptions;
    private static final Object preferenceReadLock=new Object();
    private static volatile boolean securityExceptionsPending,securityExceptionsWriteFailed;
    static String securityExceptionsRequested(Context c){
        String confirmed=confirmedSecurityExceptions;
        if(confirmed!=null)return confirmed;
        synchronized(preferenceReadLock){
            if(confirmedSecurityExceptions==null){
                String legacy="!";
                try{String stored=c.getSharedPreferences("bp",0).getString(SECURITY_EXCEPTIONS,"");if(stored!=null)legacy=stored;}
                catch(ClassCastException corrupt){}
                confirmedSecurityExceptions=protectionFile(c,SECURITY_EXCEPTIONS).read(legacy,"!");
            }
            return confirmedSecurityExceptions;
        }
    }
    static boolean securityExceptionsPending(){return securityExceptionsPending;}
    static boolean securityExceptionsWriteFailed(){return securityExceptionsWriteFailed;}
    /** Invalid saved input grants no exceptions. Never merge with advertising exceptions. */
    static Set<String> securityExceptionSet(String raw){
        if(ExceptionInput.validate(raw)!=ExceptionInput.Result.OK)return Collections.emptySet();
        Set<String> result=new HashSet<>();
        for(String token:raw.split("[\\s,;]+"))if(!token.isEmpty())result.add(RuleParser.domain(token));
        return result;
    }
    /** Worker only; a stale editor cannot replace another confirmed choice. A failed
     * atomic write leaves the last confirmed value unchanged. */
    static synchronized void setSecurityExceptions(Context c,String expected,String raw)throws IOException{
        RuleParser.checkInterrupted();
        if(ExceptionInput.validate(raw)!=ExceptionInput.Result.OK)throw new IOException("Invalid security exceptions");
        String previous=securityExceptionsRequested(c);
        if(!previous.equals(expected))throw new IOException("Stale security exception edit");
        confirmedSecurityExceptions=previous;
        try{
            saveProtectionPreference(c,SECURITY_EXCEPTIONS,previous,raw);
        }catch(IOException|RuntimeException failure){
            securityExceptionsWriteFailed=true;
            throw failure;
        }
        confirmedSecurityExceptions=raw;securityExceptionsWriteFailed=false;securityExceptionsPending=true;
        // A confirmed change must be applied through the same full publication path as refresh.
        load(c);
    }
    /** Security exceptions were removed from the application. A list saved by an older version
     * is emptied once, on a worker; the DNS route already ignores it if this write fails. */
    static void retireSecurityExceptions(Context c){
        String saved=securityExceptionsRequested(c);
        if(!saved.isEmpty())try{setSecurityExceptions(c,saved,"");}catch(IOException|RuntimeException retryNextStart){/* no success claim */}
    }
    private static final class Prepared {
        final RuleParser.Parsed rules;
        final Object revision;
        final Set<String> securityAllow;
        Prepared(RuleParser.Parsed rules,Object revision,Set<String> securityAllow){this.rules=rules;this.revision=revision;this.securityAllow=securityAllow;}
    }
    private static Prepared build(Context c,RuleParser.Parsed downloaded,boolean signed)throws IOException{
        // In signed mode neither the legacy deny list nor its source-provided allow
        // rules are trusted. Only explicit local user exceptions survive migration.
        RuleParser.Parsed builtIn=signed?new RuleParser.Parsed(new HashSet<>(),new HashSet<>()):
                RuleParser.parseBoth(c.getAssets().open("domains.txt"));
        final String user;final Object revision;
        synchronized(exceptionRevision){
            user=c.getSharedPreferences("bp",0).getString("exceptions","");
            revision=exceptionRevision.current();
        }
        RuleParser.Parsed merged=downloaded==null?builtIn:downloaded;
        merged.mergeRules(builtIn,user);
        return new Prepared(merged,revision,securityExceptionSet(securityExceptionsRequested(c)));
    }
    static synchronized void load(Context c)throws IOException{
        choiceEpoch++;
        try{
            RuleRuntime next=runtimeForPublication(c);
            boolean signed=next.usesSignedAdvertising();
            File f=new File(c.getFilesDir(),"rules.txt");AtomicFile store=new AtomicFile(f);
            RuleParser.Parsed downloaded=null;
            if(!signed&&(f.exists()||new File(f.getPath()+".bak").exists())){
                try{downloaded=RuleParser.downloaded(store.openRead());}catch(InterruptedIOException cancelled){throw cancelled;}catch(IOException ignored){
                    RuleParser.checkInterrupted();
                    // Invalid/unreadable persisted filters: use built-in rules and user exceptions.
                    c.getSharedPreferences("bp",0).edit().remove("filters").putString("filter_status","Filtres locaux utilisés : liste enregistrée indisponible").apply();
                }
            }
            Prepared merged=build(c,downloaded,signed);
            if(signed)next.prepareReinforced(reinforcedRules(c,reinforcedRequested(c)));
            next.replaceBase(merged.rules.deny,merged.rules.allow,merged.securityAllow,downloaded!=null,()->{},securityRequested(c),advertisingRequested(c));
            runtime=next;experimentalInitialized=true;
            exceptionRevision.published(merged.revision);
            securityExceptionsPending=false;
            publicationCompleted();
        }finally{choiceEpoch++;}
    }
    /** Caller holds Rules.class: first publication, including a scheduled refresh,
     * must use the recorded choices rather than the ordinary placeholder runtime. */
    // Hash only the disposable recipe anchor; propagate failure to the caller.
    private static String recipeAnchorPin(byte[] der)throws IOException{
        StringBuilder hex=new StringBuilder();
        try{
            for(byte b:java.security.MessageDigest.getInstance("SHA-256").digest(der))
                hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
        }catch(java.security.GeneralSecurityException e){throw new IOException(e);}
        return hex.toString();
    }
    private static final String OFFICIAL_ADS_PIN="416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10";
    private static String previewPin(Context c)throws IOException{
        return new String(ExperimentalFeedBootstrap.read(name->c.getAssets().open(name),
                "recipe-ads-pin.txt",64),java.nio.charset.StandardCharsets.US_ASCII);
    }
    private static boolean phonePreview(Context c)throws IOException{
        java.io.InputStream stream;
        try{stream=c.getAssets().open("recipe-ads-phone-preview.txt");}
        catch(java.io.FileNotFoundException absent){return false;}
        try(java.io.InputStream in=stream){
            byte[] expected="j3-phone-preview".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            for(byte value:expected)if(in.read()!=(value&255))throw new IOException("Invalid phone preview marker");
            if(in.read()!=-1)throw new IOException("Oversized phone preview marker");
            return true;
        }
    }
    private static RuleRuntime runtimeForPublication(Context c)throws IOException{
        if(experimentalInitialized)return runtime;
        // Only a reviewed build-time configuration can select the operational signed path.
        // Configuration/anchor failures propagate; never fall back to the historical filter.
        if(SignedFeedBootstrap.configured())return SignedFeedBootstrap.create(
                new File(c.getFilesDir(),SignedFeedBootstrap.DIRECTORY).toPath(),name->c.getAssets().open(name),
                System::currentTimeMillis,securityRequested(c),advertisingRequested(c),SignedFeedBootstrap.APPROVED);
        if((BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE){
            boolean previewMarker=phonePreview(c);
            if(BuildConfig.LEAN_QUALIFICATION && !previewMarker)throw new IOException("Missing lean qualification marker");
            if(previewMarker){
                String pin=previewPin(c);
                // The official qualification marker selects a fixed, independently pinned
                // route only in debug recipe builds. No production admission is implied.
                if(pin.equals(OFFICIAL_ADS_PIN)){
                    SignedFeedBootstrap.Profile official=new SignedFeedBootstrap.Profile("adaway",
                            "https://pepouze-filters.pages.dev/signed-advertising-domains.txt",
                            "https://pepouze-filters.pages.dev/signed-advertising-manifest.txt",
                            OFFICIAL_ADS_PIN);
                    return SignedFeedBootstrap.create(new File(c.getFilesDir(),"j3-official-ads-recipe").toPath(),
                            name->c.getAssets().open(name),System::currentTimeMillis,securityRequested(c),advertisingRequested(c),
                            new SignedFeedBootstrap.Configuration(null,official));
                }
                if(BuildConfig.LEAN_QUALIFICATION)throw new IOException("Invalid lean qualification anchor");
                SignedFeedBootstrap.Profile preview=new SignedFeedBootstrap.Profile("j3-phone-preview",
                        "https://example.invalid/body","https://example.invalid/manifest",pin);
                return SignedFeedBootstrap.create(new File(c.getFilesDir(),"j3-phone-preview").toPath(),
                        name->c.getAssets().open(name),System::currentTimeMillis,securityRequested(c),advertisingRequested(c),
                        new SignedFeedBootstrap.Configuration(null,preview));
            }
            File live=new File(c.getFilesDir(),"live-ads-input");
            if(new File(live,"vpn-recipe-enabled").isFile()){
                byte[] der=ExperimentalFeedBootstrap.read(name->new java.io.FileInputStream(new File(live,name)),
                        "signed-advertising-public.der",1024);
                String pin=recipeAnchorPin(der);
                SignedFeedBootstrap.Profile profile=new SignedFeedBootstrap.Profile("j3-live-recipe",
                        "https://example.invalid/body","https://example.invalid/manifest",pin);
                return SignedFeedBootstrap.create(new File(c.getFilesDir(),"live-ads-vpn-store").toPath(),
                        name->new java.io.FileInputStream(new File(live,name)),System::currentTimeMillis,
                        securityRequested(c),advertisingRequested(c),new SignedFeedBootstrap.Configuration(null,profile));
            }
            String pin=new String(ExperimentalFeedBootstrap.read(name->c.getAssets().open(name),
                    "recipe-ads-pin.txt",64),java.nio.charset.StandardCharsets.US_ASCII);
            String revision=new String(ExperimentalFeedBootstrap.read(name->c.getAssets().open(name),
                    "recipe-ads-revision.txt",40),java.nio.charset.StandardCharsets.US_ASCII);
            if(!revision.matches("[0-9a-f]{40}"))throw new IOException("Invalid recipe revision");
            SignedFeedBootstrap.Profile ads=new SignedFeedBootstrap.Profile("j2-recipe-ads",
                    "https://raw.githubusercontent.com/"+BuildConfig.RECIPE_REPOSITORY+"/"+revision+"/tests/fixtures/j3-ads-renewal.txt",
                    "https://raw.githubusercontent.com/"+BuildConfig.RECIPE_REPOSITORY+"/"+revision+"/tests/fixtures/j3-ads-rejected.manifest",pin);
            return SignedFeedBootstrap.create(new File(c.getFilesDir(),"j2-recipe-ads").toPath(),
                    name->c.getAssets().open(name),System::currentTimeMillis,securityRequested(c),advertisingRequested(c),
                    new SignedFeedBootstrap.Configuration(null,ads));
        }
        return ExperimentalFeedBootstrap.create(
                new File(c.getFilesDir(),"experimental-security").toPath(),name->c.getAssets().open(name),System::currentTimeMillis,securityRequested(c),advertisingRequested(c));
    }
    private static final String SECURITY_CHOICE="experimental_security_enabled";
    // Confirmed choices are cached independently of legacy preferences.
    private static volatile Boolean confirmedSecurityChoice,confirmedAdvertisingChoice;
    static boolean securityRequested(Context c){
        Boolean confirmed=confirmedSecurityChoice;
        if(confirmed!=null)return confirmed;
        synchronized(preferenceReadLock){
            if(confirmedSecurityChoice==null)confirmedSecurityChoice=readProtectionChoice(c,SECURITY_CHOICE);
            return confirmedSecurityChoice;
        }
    }
    /** Worker-thread only. Persist a requested choice before applying it. Actual protection
     * is always read from current(), never inferred from the preference. Failed transitions
     * are reported; the requested choice is retried on a fresh process start.
     * Before first publication, only the preference is recorded. */
    static synchronized void setSecurityRequested(Context c,boolean enabled)throws IOException{
        choiceEpoch++;
        try{
            RuleParser.checkInterrupted();
            boolean previous=securityRequested(c);
            confirmedSecurityChoice=previous;
            saveProtectionPreference(c,SECURITY_CHOICE,Boolean.toString(previous),Boolean.toString(enabled));
            confirmedSecurityChoice=enabled;
            try{if(experimentalInitialized)runtime.setSecurityEnabled(enabled);}
            catch(IOException|RuntimeException failure){throw new SecurityChoiceCommand.ApplicationFailure(completedPublication,failure);}
        }finally{choiceEpoch++;}
    }
    private static final String ADVERTISING_CHOICE="experimental_advertising_enabled";
    static boolean advertisingRequested(Context c){
        Boolean confirmed=confirmedAdvertisingChoice;
        if(confirmed!=null)return confirmed;
        synchronized(preferenceReadLock){
            if(confirmedAdvertisingChoice==null)confirmedAdvertisingChoice=readProtectionChoice(c,ADVERTISING_CHOICE);
            return confirmedAdvertisingChoice;
        }
    }
    /** Same worker-only persistence and serialization contract as security choice. */
    static synchronized void setAdvertisingRequested(Context c,boolean enabled)throws IOException{
        choiceEpoch++;
        try{
            RuleParser.checkInterrupted();
            boolean previous=advertisingRequested(c);
            confirmedAdvertisingChoice=previous;
            saveProtectionPreference(c,ADVERTISING_CHOICE,Boolean.toString(previous),Boolean.toString(enabled));
            confirmedAdvertisingChoice=enabled;
            try{if(experimentalInitialized)runtime.setAdvertisingEnabled(enabled);}
            catch(IOException|RuntimeException failure){throw new SecurityChoiceCommand.ApplicationFailure(completedPublication,failure);}
        }finally{choiceEpoch++;}
    }
    private static final String REINFORCED_CHOICE="reinforced_blocking";
    private static volatile Boolean confirmedReinforcedChoice;
    /** Off unless the user asked for it: these rules can remove a part of some sites. */
    static boolean reinforcedRequested(Context c){
        Boolean confirmed=confirmedReinforcedChoice;
        if(confirmed!=null)return confirmed;
        synchronized(preferenceReadLock){
            if(confirmedReinforcedChoice==null)confirmedReinforcedChoice="true".equals(protectionFile(c,REINFORCED_CHOICE).read("false","false"));
            return confirmedReinforcedChoice;
        }
    }
    static synchronized void setReinforcedRequested(Context c,boolean enabled)throws IOException{
        choiceEpoch++;
        try{
            RuleParser.checkInterrupted();
            boolean previous=reinforcedRequested(c);
            if(!protectionFile(c,REINFORCED_CHOICE).write(Boolean.toString(enabled)))throw new IOException("Protection preference not saved");
            try{if(experimentalInitialized)runtime.setReinforced(reinforcedRules(c,enabled));}
            catch(IOException|RuntimeException failure){
                // Never show a choice that is not applied.
                protectionFile(c,REINFORCED_CHOICE).write(Boolean.toString(previous));
                throw failure;
            }
            confirmedReinforcedChoice=enabled;
        }finally{choiceEpoch++;}
    }
    private static ScopedAdvertisingFeed.Parsed reinforcedRules(Context c,boolean wanted)throws IOException{
        return wanted?ScopedAdvertisingFeed.parse(c.getAssets().open("reinforced.txt")):null;
    }
    private static ProtectionPreferenceFile protectionFile(Context c,String key){
        return new ProtectionPreferenceFile(c.getNoBackupFilesDir().toPath().resolve("protection-"+key));
    }
    private static boolean readProtectionChoice(Context c,String key){
        boolean legacy=true;
        try{legacy=c.getSharedPreferences("bp",0).getBoolean(key,true);}catch(ClassCastException invalid){}
        return !"false".equals(protectionFile(c,key).read(Boolean.toString(legacy),"true"));
    }
    private static void saveProtectionPreference(Context c,String key,String previous,String next)throws IOException{
        android.content.SharedPreferences prefs=c.getSharedPreferences("bp",0);
        ProtectionPreferenceFile file=protectionFile(c,key);
        boolean saved=prefs.contains(key)?file.writeMigrating(previous,next,()->prefs.edit().remove(key).commit()):file.write(next);
        if(!saved)throw new IOException("Protection preference not saved");
    }
    /** Worker-only cold-start gate. Never infer the configured mode from the placeholder.
     * A failed load is retryable; no network selection occurs before it succeeds. */
    private static synchronized RuleRuntime maintenanceRuntime(Context c)throws IOException{
        RuleParser.checkInterrupted();
        if(!experimentalInitialized)load(c);
        RuleParser.checkInterrupted();
        return runtime;
    }
    private static long lastRecovery=-1; // main looper only
    /** A wrong date can remove filters that are still good. Once the date is right again, take them back from the
     * authenticated file, without the network. Nothing expired or altered can return this way. */
    static void recoverFilters(Context context,long elapsed){
        SecurityRulePublication.State seen=current();
        if(!seen.loaded||!seen.advertisingEnabled||seen.advertisingActive()||!runtime.usesSignedAdvertising()
                ||lastRecovery>=0&&elapsed-lastRecovery<60000)return;
        lastRecovery=elapsed;
        try{new Thread(()->{
            synchronized(Rules.class){
                choiceEpoch++;
                try{runtime.recoverAdvertising();}
                catch(IOException|RuntimeException stillUnavailable){/* the next signed renewal may help */}
                finally{choiceEpoch++;}
            }
        },"bp-recover").start();}catch(RuntimeException unavailable){/* next minute */}
    }
    static boolean needsInitialFilterCheck(Context c){
        android.content.SharedPreferences prefs=c.getSharedPreferences("bp",0);
        // Select the same fixed official recipe as runtimeForPublication, without
        // constructing an index, verifying signatures or touching the network here.
        boolean approved=SignedFeedBootstrap.configured();
        boolean officialRecipe=false;
        if(!approved&&(BuildConfig.DEBUG||BuildConfig.LEAN_QUALIFICATION)&&BuildConfig.VPN_RECIPE_ROUTE){
            try{officialRecipe=phonePreview(c)&&OFFICIAL_ADS_PIN.equals(previewPin(c));}
            catch(IOException invalid){return true;} // worker validates assets; no unsigned fallback
        }
        if(!approved&&!officialRecipe)return RefreshPlan.startupLegacyDue(lastCheck(prefs,"filters"),System.currentTimeMillis());
        return RefreshPlan.startupSignedDue(approved&&SignedFeedBootstrap.APPROVED.security!=null&&securityRequested(c),
                maintenanceLastCheck(prefs,"signed_security_checked"),advertisingRequested(c),
                maintenanceLastCheck(prefs,"signed_advertising_checked"),System.currentTimeMillis());
    }
    static long lastCheck(android.content.SharedPreferences prefs,String key){
        try{return prefs.getLong(key,0);}catch(ClassCastException invalid){return 0;}
    }
    static String maintenanceError(android.content.SharedPreferences prefs,String key){
        try{return prefs.getString(key+"_error","");}catch(ClassCastException invalid){return "";}
    }
    private static long maintenanceLastCheck(android.content.SharedPreferences prefs,String key){
        return maintenanceError(prefs,key).isEmpty()?lastCheck(prefs,key):0;
    }
    private static void recordMaintenanceFailure(Context c,String key){
        if(Thread.currentThread().isInterrupted())return;
        try{c.getSharedPreferences("bp",0).edit().putString(key+"_error","Vérification non aboutie. Nouvelle tentative prévue.").apply();}
        catch(RuntimeException unavailable){/* no success claim */}
    }
    /** No network or index construction in the scheduler. No Security wakeup for the DNS-only profile. */
    static boolean hasConfiguredSecurityFeed(){
        return SignedFeedBootstrap.configured()&&SignedFeedBootstrap.APPROVED.security!=null;
    }
    static boolean usesSignedAdvertising(Context c)throws IOException{
        return maintenanceRuntime(c).usesSignedAdvertising();
    }
    /** Reuse the filter job for both signed families. No endpoint means no network.
     * A failure of one family must not prevent the other, except actual cancellation.
     * Success timestamps are independent local scheduling hints, never trust evidence. */
    static boolean maintainSigned(Context c,boolean manual){
        return maintainSigned(c,manual,null);
    }
    static boolean maintainSigned(Context c,boolean manual,SecurityFeedManifest.Family only){
        try{
            RuleRuntime target=maintenanceRuntime(c);
            return maintainSigned(c,target,manual,target::downloadConfiguredManifest,System::currentTimeMillis,only);
        }catch(InterruptedIOException cancelled){Thread.currentThread().interrupt();return false;}
        catch(IOException|RuntimeException unavailable){return false;}
    }
    static boolean maintainSigned(Context c,RuleRuntime target,boolean manual,RuleRuntime.ManifestDownload download,java.util.function.LongSupplier checkedAt){
        return maintainSigned(c,target,manual,download,checkedAt,null);
    }
    static boolean maintainSigned(Context c,RuleRuntime target,boolean manual,RuleRuntime.ManifestDownload download,
            java.util.function.LongSupplier checkedAt,SecurityFeedManifest.Family only){
        boolean success=true;
        for(SecurityFeedManifest.Family family:SecurityFeedManifest.Family.values()){
            if(only!=null&&only!=family)continue;
            if(Thread.currentThread().isInterrupted())return false;
            if(!target.hasRenewalEndpoint(family))continue;
            boolean security=family==SecurityFeedManifest.Family.SECURITY;
            String key=security?"signed_security_checked":"signed_advertising_checked";
            try{
                android.content.SharedPreferences prefs=c.getSharedPreferences("bp",0);
                long last=maintenanceLastCheck(prefs,key);
                boolean requested=security?securityRequested(c):advertisingRequested(c);
                RuleRuntime.SignedCheck result=target.maintainSigned(family,requested,manual,last,download);
                RuleParser.checkInterrupted();
                if(result==RuleRuntime.SignedCheck.VERIFIED){
                    // Record the actual authenticated generation, not merely a job completion.
                    SecurityRulePublication.State observed=target.current();
                    SecurityFeedManifest manifest=security?observed.manifest:observed.advertisingManifest;
                    if(manifest==null){success=false;recordMaintenanceFailure(c,key);continue;}
                    if(!prefs.edit().putLong(key,checkedAt.getAsLong())
                            .putLong(key+"_sequence",manifest.sequence())
                            .putString(key+"_trigger",manual?"manual":"scheduled").remove(key+"_error").commit()){
                        success=false;recordMaintenanceFailure(c,key);
                    }
                }
            }catch(InterruptedIOException interrupted){
                // A socket timeout is a family failure; explicit cancellation stops the batch.
                if(Thread.currentThread().isInterrupted()||!(interrupted instanceof java.net.SocketTimeoutException)){
                    Thread.currentThread().interrupt();return false;
                }
                success=false;recordMaintenanceFailure(c,key);
            }catch(IOException|RuntimeException failure){success=false;recordMaintenanceFailure(c,key);}
        }
        return success&&!Thread.currentThread().isInterrupted();
    }
    private static final Object REFRESH_LOCK=new Object();
    static void refresh(Context c)throws IOException{synchronized(REFRESH_LOCK){
        if(usesSignedAdvertising(c))throw new IOException("Unsigned advertising download prohibited");
        // A private, bounded staging file replaces the full in-memory download.
        try(RuleStaging staged=new RuleStaging(c.getCacheDir())){
            Net.Budget budget=new Net.Budget(60000);
            javax.net.ssl.HttpsURLConnection con=Net.get(URL,false,budget);
            try{staged.receive(Net.body(con,budget,RuleParser.MAX_BYTES));}finally{con.disconnect();}
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            publishRefresh(c,staged);
        }
    }}
    /** Publish only an already staged, bounded input. Same writer lock as load and choices. */
    static synchronized void publishRefresh(Context c,RuleStaging staged)throws IOException{
        choiceEpoch++;
        try{
            // Serialize parsing/build with load(), but never hold this lock during HTTPS.
            RuleRuntime next=runtimeForPublication(c);
            if(next.usesSignedAdvertising())throw new IOException("Unsigned advertising publication prohibited");
            RuleParser.Parsed parsed=staged.parse();
            Prepared merged=build(c,parsed,false);
            next.replaceBase(merged.rules.deny,merged.rules.allow,merged.securityAllow,true,()->{
                AtomicFile file=new AtomicFile(new File(c.getFilesDir(),"rules.txt"));
                FileOutputStream o=file.startWrite();
                try{staged.copyTo(o);if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();file.finishWrite(o);}
                catch(IOException|RuntimeException e){file.failWrite(o);throw e;}
            },securityRequested(c),advertisingRequested(c));
            runtime=next;experimentalInitialized=true;
            exceptionRevision.published(merged.revision);
            securityExceptionsPending=false;
            c.getSharedPreferences("bp",0).edit().putLong("filters",System.currentTimeMillis()).apply();
            publicationCompleted();
        }finally{choiceEpoch++;}
    }
}
