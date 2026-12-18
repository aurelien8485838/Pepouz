package fr.bloquepub.app;

import android.content.Context;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/** Isolated, explicit debug-only HTTPS renewal of a reviewed official G1 or G2 seed.
 * Never modifies Rules, preferences, VPN state, or an installed filter store. */
final class OfficialAdsRecipe {
    private static final String PIN="416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10";
    private static final String G1="1b6f38e196295dc7ba4f0150537165790e18103c4d0f2298cc9c8f0cc13ee234";
    private static final String G2="555608541e15e1a386f3edb828596c9d06fef73a9d4be0a4d6260b802486ab49";
    private static final String G3="ce6afbb1023cf1bffd0b8430b025c22154b945f1105e26547a804ea5a558ab98";
    private static final String BODY_PIN="89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c";
    private static final String BASE="https://pepouze-filters.pages.dev/";
    private static final String MANIFEST=BASE+"signed-advertising-manifest.txt";
    private static final String BODY=BASE+"signed-advertising-domains.txt";
    private static final SecurityFeedManifest.Family FAMILY=SecurityFeedManifest.Family.ADVERTISING;
    private static void require(boolean ok,String step)throws IOException{
        if(!ok)throw new IOException(step);
    }
    private static String hash(byte[] bytes)throws GeneralSecurityException{
        StringBuilder out=new StringBuilder(64);
        for(byte b:MessageDigest.getInstance("SHA-256").digest(bytes))
            out.append(String.format(Locale.ROOT,"%02x",b&255));
        return out.toString();
    }
    private static RuleRuntime open(Path dir,ExperimentalFeedBootstrap.Assets seed)throws IOException{
        SignedFeedBootstrap.Profile profile=new SignedFeedBootstrap.Profile("adaway",BODY,MANIFEST,PIN);
        RuleRuntime runtime=SignedFeedBootstrap.create(dir,seed,System::currentTimeMillis,false,true,
            new SignedFeedBootstrap.Configuration(null,profile));
        runtime.replaceBase(Collections.emptySet(),Collections.emptySet(),false,()->{});
        return runtime;
    }
    private static SecurityFeedManifest active(RuleRuntime runtime,long sequence)throws IOException{
        SecurityRulePublication.State state=runtime.current();
        require(state.advertisingActive()&&state.advertisingManifest!=null&&
                state.advertisingManifest.sequence()==sequence,"active generation");
        return state.advertisingManifest;
    }
    /** Authenticate a first installation from the real HTTPS endpoint, without a
     * historical seed. Distinct from the G1 -> G2 renewal qualification. */
    static String fresh(Context context)throws Exception{
        require(BuildConfig.DEBUG&&BuildConfig.VPN_RECIPE_ROUTE&&!SignedFeedBootstrap.configured(),"recipe gate");
        byte[] der=ExperimentalFeedBootstrap.read(name->Files.newInputStream(context.getFilesDir().toPath().resolve("official-fresh-public.der"),LinkOption.NOFOLLOW_LINKS),
                "signed-advertising-public.der",1024);
        require(PIN.equals(hash(der)),"reviewed public anchor");
        ExperimentalFeedBootstrap.Assets seed=name->{
            if(name.equals("signed-advertising-public.der"))return new ByteArrayInputStream(der);
            throw new FileNotFoundException("No seed in fresh HTTPS recipe");
        };
        Path dir=Files.createTempDirectory(context.getCacheDir().toPath(),"official-ads-fresh-");
        try{
            RuleRuntime runtime=open(dir,seed);
            require(!runtime.current().advertisingActive()&&runtime.current().advertisingManifest==null,"empty baseline");
            byte[] g2=runtime.downloadConfiguredManifest(FAMILY,MANIFEST);
            require(G2.equals(hash(g2)),"reviewed live G2 identity");
            require(runtime.maintainSigned(FAMILY,true,true,0,(family,url)->{
                require(family==FAMILY&&MANIFEST.equals(url),"fixed manifest route");
                return g2;
            })==RuleRuntime.SignedCheck.VERIFIED,"first authenticated maintenance");
            active(runtime,2);
            PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            SecurityFeedStore store=new SecurityFeedStore(dir,"adaway",key,FAMILY);
            require(store.floor()==2,"persisted floor");
            RuleRuntime restarted=open(dir,seed);
            active(restarted,2);
            require(restarted.renewAdvertising(true,(family,url)->g2)==SecurityFeedCoordinator.RenewalResult.UNCHANGED,
                    "same generation idempotence");
            require(store.floor()==2,"unchanged floor");
            return "PASS official G2 fresh HTTPS acquisition; persisted floor 2; reopened runtime; unchanged replay\n"
                +"PEPOUZ_OFFICIAL_ADS_FRESH_PASS\n";
        }finally{
            try(java.util.stream.Stream<Path> paths=Files.walk(dir)){
                for(Path p:(Iterable<Path>)paths.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);
            }
        }
    }

    static String run(Context context)throws Exception{
        require(BuildConfig.DEBUG&&BuildConfig.VPN_RECIPE_ROUTE&&!SignedFeedBootstrap.configured(),"recipe gate");
        // Files are supplied by the operator to a fixed private debug input folder.
        // No arbitrary paths, endpoints, clocks, pins or trust overrides.
        Path input=context.getFilesDir().toPath().resolve("official-g1-input");
        ExperimentalFeedBootstrap.Assets seed=name->{
            if(!Arrays.asList("signed-advertising-public.der","signed-advertising-manifest.txt",
                              "signed-advertising-domains.txt").contains(name))throw new IOException("unexpected input");
            Path file=input.resolve(name);
            if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))throw new IOException("missing seed input");
            return Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS);
        };
        byte[] der=ExperimentalFeedBootstrap.read(seed,"signed-advertising-public.der",1024);
        byte[] prior=ExperimentalFeedBootstrap.read(seed,"signed-advertising-manifest.txt",2048);
        byte[] body=ExperimentalFeedBootstrap.read(seed,"signed-advertising-domains.txt",4194304);
        String priorHash=hash(prior);
        final long from=G1.equals(priorHash)?1:G2.equals(priorHash)?2:0;
        require(PIN.equals(hash(der))&&from!=0&&BODY_PIN.equals(hash(body)),"reviewed seed identity");
        final long to=from+1;
        final String nextPin=from==1?G2:G3;
        ExperimentalFeedBootstrap.Assets snapshot=name->{
            switch(name){
                case "signed-advertising-public.der": return new ByteArrayInputStream(der);
                case "signed-advertising-manifest.txt": return new ByteArrayInputStream(prior);
                case "signed-advertising-domains.txt": return new ByteArrayInputStream(body);
                default: throw new FileNotFoundException("Unexpected seed asset");
            }
        };
        Path dir=Files.createTempDirectory(context.getCacheDir().toPath(),"official-ads-recipe-");
        try{
            RuleRuntime runtime=open(dir,snapshot);
            SecurityFeedManifest before=active(runtime,from);
            // Download the live manifest through the production transport, and
            // allow only the independently reviewed successor for this campaign.
            byte[] next=runtime.downloadConfiguredManifest(FAMILY,MANIFEST);
            require(nextPin.equals(hash(next)),"reviewed live successor identity");
            RuleRuntime.SignedCheck result=runtime.maintainSigned(FAMILY,true,true,0,(family,url)->{
                require(family==FAMILY&&MANIFEST.equals(url),"fixed manifest route");
                return next;
            });
            require(result==RuleRuntime.SignedCheck.VERIFIED,"maintenance result");
            SecurityFeedManifest after=active(runtime,to);
            require(after.expires()>before.expires(),"renewed validity");
            PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            SecurityFeedStore store=new SecurityFeedStore(dir,"adaway",key,FAMILY);
            require(store.floor()==to,"persisted floor");
            RuleRuntime restarted=open(dir,snapshot);
            active(restarted,to);
            boolean rejected=false;
            try{restarted.renewAdvertising(true,(family,url)->prior);}
            catch(IOException expected){rejected=true;}
            require(rejected,"rollback refusal");
            active(restarted,to);
            require(store.floor()==to,"floor after rollback");
            return "PASS official G"+from+" -> G"+to+" HTTPS maintenance; persisted floor "+to+"; reopened runtime; rollback rejected\n"
                +"PEPOUZ_OFFICIAL_ADS_RENEWAL_PASS\n";
        }finally{
            // Only delete the unique temporary directory created by this invocation.
            try(java.util.stream.Stream<Path> paths=Files.walk(dir)){
                for(Path p:(Iterable<Path>)paths.sorted(Comparator.reverseOrder())::iterator)Files.deleteIfExists(p);
            }
        }
    }
}
