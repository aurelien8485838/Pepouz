package fr.pepouz.app;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.function.LongSupplier;

/** Fixed, build-reviewed trust for both signed families. No remote config or UI switch.
 * This experimental checkout has no approved operational sources or anchors. */
final class SignedFeedBootstrap {
    // The first operational trust namespace must not reuse the offline experimental store.
    // Never change/delete this directory to recover a failure or rotate a key.
    static final String DIRECTORY = "signed-filters-v1";
    static final Configuration APPROVED = null;
    private SignedFeedBootstrap() {}

    static final class Profile {
        final String source, body, manifest, publicKeySha256;
        final DelegatedFeedTrust delegation;
        final PublicKey previousDirectKey;
        Profile(String source,String body,String manifest,String publicKeySha256) {
            this(source,body,manifest,publicKeySha256,null);
        }
        Profile(String source,String body,String manifest,String publicKeySha256,DelegatedFeedTrust delegation){
            this(source,body,manifest,publicKeySha256,delegation,null);
        }
        private Profile(String source,String body,String manifest,String publicKeySha256,DelegatedFeedTrust delegation,
                PublicKey previousDirectKey){
            this.source=source;this.body=body;this.manifest=manifest;this.publicKeySha256=publicKeySha256;
            this.delegation=delegation;this.previousDirectKey=previousDirectKey;
        }
    }
    /** Resolve a build-reviewed profile from public assets only. Both pins are
     * supplied independently by the caller, not by an asset or remote response. */
    static Profile delegatedProfile(ExperimentalFeedBootstrap.Assets assets,Profile profile,
            SecurityFeedManifest.Family family,byte[] rootPin,byte[] checkpoint,long now)throws IOException{
        if(profile==null||profile.delegation!=null||family==null||assets==null)
            throw new IOException("Invalid delegated profile input");
        validate(profile,new HashSet<>());
        PublicKey delegate=key(assets,profile,family);
        byte[] der=ExperimentalFeedBootstrap.read(assets,"signed-root-public.der",1024);
        try{
            PublicKey root=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            if(!Arrays.equals(der,root.getEncoded()))throw new IOException("Noncanonical root key");
            String prefix=prefix(family);
            byte[] message=ExperimentalFeedBootstrap.read(assets,prefix+"-delegation.txt",1024);
            byte[] signature=ExperimentalFeedBootstrap.read(assets,prefix+"-delegation.sig",512);
            DelegatedFeedTrust trust=DelegatedFeedTrust.decode(family,profile.source,delegate,root,
                    rootPin,checkpoint,message,signature,now);
            return new Profile(profile.source,profile.body,profile.manifest,profile.publicKeySha256,trust);
        }catch(GeneralSecurityException e){throw new IOException("Invalid delegation root",e);}
    }

    /** Explicit V2-only profile loader; no fallback to the V1 envelope. */
    static Profile scopedAdvertisingProfile(ExperimentalFeedBootstrap.Assets assets,Profile profile,
            byte[] rootPin,byte[] checkpoint,long now)throws IOException{
        return scopedAdvertisingProfile(assets,profile,rootPin,checkpoint,null,now);
    }
    /** Optional predecessor is separately pinned in the build, never discovered online. */
    static Profile scopedAdvertisingProfile(ExperimentalFeedBootstrap.Assets assets,Profile profile,
            byte[] rootPin,byte[] checkpoint,byte[] previousDirectPin,long now)throws IOException{
        return resolveScoped(assets,profile,rootPin,checkpoint,previousDirectPin,now,true);
    }
    private static Profile resolveScoped(ExperimentalFeedBootstrap.Assets assets,Profile profile,
            byte[] rootPin,byte[] checkpoint,byte[] previousDirectPin,long now,boolean requireFresh)throws IOException{
        if(profile==null||profile.delegation!=null||assets==null)
            throw new IOException("Invalid scoped profile input");
        validate(profile,new HashSet<>());
        var family=SecurityFeedManifest.Family.ADVERTISING;
        PublicKey delegate=key(assets,profile,family);
        byte[] der=ExperimentalFeedBootstrap.read(assets,"signed-root-public.der",1024);
        try{
            PublicKey root=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            if(!Arrays.equals(der,root.getEncoded()))throw new IOException("Noncanonical root key");
            byte[] message=ExperimentalFeedBootstrap.read(assets,"signed-advertising-delegation-v2.txt",1024);
            byte[] signature=ExperimentalFeedBootstrap.read(assets,"signed-advertising-delegation-v2.sig",512);
            DelegatedFeedTrust trust=requireFresh?
                    DelegatedFeedTrust.decodeV2(family,profile.source,delegate,root,rootPin,checkpoint,message,signature,now):
                    DelegatedFeedTrust.decodeV2ForStore(family,profile.source,delegate,root,rootPin,checkpoint,message,signature);
            PublicKey previous=null;
            if(previousDirectPin!=null){
                byte[] prior=ExperimentalFeedBootstrap.read(assets,"signed-advertising-previous-direct.der",1024);
                if(previousDirectPin.length!=32||!MessageDigest.isEqual(previousDirectPin,MessageDigest.getInstance("SHA-256").digest(prior)))
                    throw new IOException("Previous direct key differs from build pin");
                previous=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(prior));
                if(!Arrays.equals(prior,previous.getEncoded())||((RSAPublicKey)previous).getModulus().equals(((RSAPublicKey)root).getModulus()))
                    throw new IOException("Invalid previous direct key");
                trust.requireDirectMigration(previous,0);
            }
            return new Profile(profile.source,profile.body,profile.manifest,profile.publicKeySha256,trust,previous);
        }catch(GeneralSecurityException e){throw new IOException("Invalid scoped root",e);}
    }

    static final class Configuration {
        final Profile security, advertising;
        private final String rootPin, scopePin, previousDirectPin, mandate;
        Configuration(Profile security,Profile advertising) {
            this(security,advertising,null,null,null,null);
        }
        private Configuration(Profile security,Profile advertising,String rootPin,String scopePin,String previousDirectPin,String mandate){
            this.mandate=mandate;
            this.security=security;this.advertising=advertising;
            this.rootPin=rootPin;this.scopePin=scopePin;this.previousDirectPin=previousDirectPin;
        }
        /** Build-only entry point for an independently reviewed public V2 handoff.
         * No I/O at class initialization and no remotely selected trust. */
        static Configuration scopedAdvertising(Profile profile,String rootPin,String scopePin,String previousDirectPin){
            return scopedAdvertising(profile,rootPin,scopePin,previousDirectPin,null);
        }
        /** The embedded mandate stays the pinned starting point. Later mandates come
         * only from this fixed route and only with the pinned root's signature. */
        static Configuration scopedAdvertising(Profile profile,String rootPin,String scopePin,String previousDirectPin,String mandate){
            if(profile==null||profile.delegation!=null||!isPin(rootPin)||!isPin(scopePin)||!isPin(previousDirectPin))
                throw new IllegalArgumentException("Invalid build-pinned Ads scope");
            return new Configuration(null,profile,rootPin,scopePin,previousDirectPin,mandate);
        }
        /** Adds the independent threat list. Its public key comes with the application and is replaced only by an update of it;
         * what the list may do is bounded by ListLimits, not by the signature alone. */
        Configuration withThreats(Profile threats){
            if(security!=null||threats==null||threats.delegation!=null)throw new IllegalArgumentException("Invalid threat profile");
            Configuration next=new Configuration(threats,advertising,rootPin,scopePin,previousDirectPin,mandate);
            next.automatic=automatic;return next;
        }
        private String[] automatic;
        /** Adds the automatic advertising route: list, manifest, root-signed open mandate. Bounded by ListLimits. */
        Configuration withAutomaticAdvertising(String body,String manifest,String openMandate){
            if(rootPin==null||automatic!=null||body==null||manifest==null||openMandate==null)throw new IllegalArgumentException("Invalid automatic route");
            Configuration next=new Configuration(security,advertising,rootPin,scopePin,previousDirectPin,mandate);
            next.automatic=new String[]{body,manifest,openMandate};return next;
        }
        private Profile resolveAdvertising(ExperimentalFeedBootstrap.Assets assets,long now)throws IOException{
            if(rootPin==null)return advertising;
            // Keep the signed-only runtime and rollback floor when the scope
            // expires. All actual feed/seed admission still requires wall time.
            return resolveScoped(assets,advertising,pinBytes(rootPin),pinBytes(scopePin),
                    pinBytes(previousDirectPin),now,false);
        }
    }
    private static boolean isPin(String pin){return pin!=null&&pin.matches("[0-9a-f]{64}");}
    private static byte[] pinBytes(String pin){
        byte[] value=new byte[32];
        for(int i=0;i<32;i++)value[i]=(byte)Integer.parseInt(pin.substring(2*i,2*i+2),16);
        return value;
    }
    static boolean configured(){return APPROVED!=null;}

    // Only the two family-specific asset names are accepted, never a path from a manifest.
    private static String prefix(SecurityFeedManifest.Family family){
        return family==SecurityFeedManifest.Family.SECURITY?"signed-security":"signed-advertising";
    }
    private static String route(String value)throws IOException {
        URL url=SecurityFeedTransport.authorized(value,value);
        // Static hosting uses simple canonical paths. Do not admit ambiguous encodings
        // or aliases of the same host/path through explicit default ports or case.
        String path=url.getPath();
        if(!path.matches("/[A-Za-z0-9._/-]+")||path.contains("//")||path.endsWith("/"))
            throw new IOException("Invalid signed distribution path");
        return url.getHost().toLowerCase(Locale.ROOT)+":443"+path;
    }
    private static void validate(Profile p,Set<String> routes)throws IOException {
        if(p==null||p.source==null||!p.source.matches("[a-z0-9][a-z0-9-]{0,63}")||
                p.publicKeySha256==null||!p.publicKeySha256.matches("[0-9a-f]{64}"))
            throw new IOException("Incomplete signed distribution profile");
        if(!routes.add(route(p.body))||!routes.add(route(p.manifest)))
            throw new IOException("Distinct signed distribution routes required");
    }
    private static PublicKey key(ExperimentalFeedBootstrap.Assets assets,Profile p,SecurityFeedManifest.Family family)throws IOException {
        byte[] der=ExperimentalFeedBootstrap.read(assets,prefix(family)+"-public.der",1024);
        try {
            byte[] expected=new byte[32];
            for(int i=0;i<expected.length;i++)expected[i]=(byte)Integer.parseInt(p.publicKeySha256.substring(2*i,2*i+2),16);
            if(!MessageDigest.isEqual(expected,MessageDigest.getInstance("SHA-256").digest(der)))
                throw new IOException("Unapproved signed distribution public key");
            PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            if(!Arrays.equals(der,key.getEncoded()))throw new IOException("Noncanonical signed distribution key");
            new SecurityFeedCoordinator.Trust(p.source,p.body,key,family);
            if(p.delegation!=null)p.delegation.requireConfiguration(family,p.source,key);
            return key;
        }catch(GeneralSecurityException e){throw new IOException("Invalid signed distribution key",e);}
    }

    interface BodyTransport {
        byte[] fetch(String configured,String requested,SecurityFeedManifest manifest)throws IOException;
        default byte[] mandate(String configured)throws IOException{
            return SecurityFeedTransport.downloadMandate(configured,configured);
        }
    }
    static RuleRuntime create(Path directory,ExperimentalFeedBootstrap.Assets assets,LongSupplier clock,
            boolean security,boolean advertising,Configuration configuration)throws IOException {
        return create(directory,assets,clock,security,advertising,configuration,SecurityFeedTransport::download);
    }
    // Host-only transport seam; the Android caller uses the fixed HTTPS transport above.
    static RuleRuntime create(Path directory,ExperimentalFeedBootstrap.Assets assets,LongSupplier clock,
            boolean security,boolean advertising,Configuration configuration,BodyTransport transport)throws IOException {
        RuleParser.checkInterrupted();
        if(configuration==null||assets==null||clock==null||transport==null)
            throw new IOException("Signed distribution configuration unavailable");
        Set<String> routes=new HashSet<>();
        Profile s=configuration.security,a=configuration.resolveAdvertising(assets,clock.getAsLong());
        if(s!=null)validate(s,routes);validate(a,routes);
        String mandate=configuration.mandate;
        if(mandate!=null&&!routes.add(route(mandate)))throw new IOException("Distinct signed distribution routes required");
        String[] automatic=configuration.automatic;
        if(automatic!=null)for(String route:automatic)if(!routes.add(route(route)))throw new IOException("Distinct signed distribution routes required");
        PublicKey sk=s==null?null:key(assets,s,SecurityFeedManifest.Family.SECURITY);
        PublicKey ak=key(assets,a,SecurityFeedManifest.Family.ADVERTISING);
        if(sk!=null&&((RSAPublicKey)sk).getModulus().equals(((RSAPublicKey)ak).getModulus()))
            throw new IOException("Independent signing keys required");
        RuleParser.checkInterrupted();
        Files.createDirectories(directory);
        if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS))throw new IOException("Invalid signed distribution directory");
        RuleRuntime runtime=new RuleRuntime(directory,s==null?null:s.source,s==null?null:s.body,sk,clock,
                s==null?null:(requested,m)->transport.fetch(s.body,requested,m),s==null?null:s.manifest,
                a.source,a.body,ak,(requested,m)->transport.fetch(automatic!=null&&automatic[0].equals(requested)?automatic[0]:a.body,requested,m),a.manifest,
                s==null?null:s.delegation,a.delegation);
        runtime.initializeSecurityChoice(security);
        runtime.initializeAdvertisingChoice(advertising);
        if(s!=null&&s.delegation==null||automatic!=null){
            ListLimits limits=ListLimits.read(ExperimentalFeedBootstrap.read(assets,"never-blocked.txt",32768));
            if(s!=null&&s.delegation==null)runtime.initializeThreatLimits(limits);
            if(automatic!=null)runtime.initializeAutomaticAdvertising(automatic[0],automatic[1],()->transport.mandate(automatic[2]),limits);
        }
        if(mandate!=null)runtime.initializeAdvertisingMandates(()->transport.mandate(mandate));
        // Seed independent empty stores from signed APK assets only. An expired or
        // missing seed is unavailable until authenticated renewal; no historical fallback.
        if(s!=null)seed(directory,assets,clock,s,sk,SecurityFeedManifest.Family.SECURITY);
        seed(directory,assets,clock,a,ak,SecurityFeedManifest.Family.ADVERTISING);
        return runtime;
    }
    private static void seed(Path dir,ExperimentalFeedBootstrap.Assets assets,LongSupplier clock,
            Profile profile,PublicKey key,SecurityFeedManifest.Family family)throws IOException {
        try {
            SecurityFeedStore store=profile.delegation==null?new SecurityFeedStore(dir,profile.source,key,family):new SecurityFeedStore(dir,profile.delegation);
            boolean migrate=false;
            try{
                if(store.floor()!=0)return; // retain even an expired authenticated rollback floor
            }catch(InterruptedIOException cancelled){throw cancelled;}
            catch(IOException incompatible){
                // Only an explicit build-reviewed V2 profile may try one-way
                // migration. The old format and signature must authenticate.
                migrate=profile.previousDirectKey!=null&&profile.delegation!=null&&profile.delegation.scoped();
            }
            String prefix=prefix(family);
            if(migrate){
                // Scope and signature are verified again inside the locked
                // migration, prior to replacing the authenticated old file.
                try{
                    SecurityManifestWire.Declaration next=SecurityManifestWire.decode(family,
                            ExperimentalFeedBootstrap.read(assets,prefix+"-manifest.txt",SecurityManifestWire.MAX_BYTES));
                    profile.delegation.verifyFeed(next,0,clock.getAsLong());
                    byte[] body=ExperimentalFeedBootstrap.read(assets,prefix+"-domains.txt",next.length);
                    store.migrateDirectToScoped(profile.previousDirectKey,clock.getAsLong(),next,body);
                    return;
                }catch(InterruptedIOException cancelled){throw cancelled;}
                catch(IOException notMigrated){RuleParser.checkInterrupted();}
            }
            // Neither readable nor migrated: a damaged file must not leave the phone without filters for good.
            // The signed seed below, or the next signed renewal, takes its place.
            store.setAsideDamaged();
            SecurityManifestWire.Declaration declaration=SecurityManifestWire.decode(family,
                    ExperimentalFeedBootstrap.read(assets,prefix+"-manifest.txt",SecurityManifestWire.MAX_BYTES));
            SecurityFeedCoordinator.Download seed=(url,m)->{
                if(!profile.body.equals(url)||m.family()!=family)throw new IOException("Unexpected seed route");
                return ExperimentalFeedBootstrap.read(assets,prefix+"-domains.txt",m.length());
            };
            SecurityFeedCoordinator coordinator=profile.delegation==null?
                new SecurityFeedCoordinator(dir,profile.source,profile.body,key,Collections.emptySet(),Collections.emptySet(),clock,seed,family):
                new SecurityFeedCoordinator(dir,profile.delegation,profile.body,Collections.emptySet(),Collections.emptySet(),clock,seed);
            coordinator.update(declaration.source,declaration.sequence,declaration.expires,declaration.length,declaration.digest(),declaration.signature());
        }catch(InterruptedIOException cancelled){throw cancelled;}
        catch(IOException unavailable){RuleParser.checkInterrupted(); /* no seed applied; authenticated maintenance may recover */}
    }
}
