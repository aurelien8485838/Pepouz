package fr.pepouz.app;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.function.LongSupplier;

/** Offline candidate only. No network fallback, no private key, no production trust. */
final class ExperimentalFeedBootstrap {
    static final String SOURCE="cert-polska-test";
    static final String ENDPOINT="https://experimental.invalid/feed";
    interface Assets { InputStream open(String name) throws IOException; }
    static byte[] read(Assets assets,String name,int max)throws IOException {
        try(InputStream in=assets.open(name); ByteArrayOutputStream out=new ByteArrayOutputStream()) {
            byte[] buf=new byte[8192]; int n;
            while((n=in.read(buf))!=-1) {
                RuleParser.checkInterrupted();
                if(n<=0||n>max-out.size())throw new IOException("Invalid experimental asset size");
                out.write(buf,0,n);
            }
            return out.toByteArray();
        }
    }
    static RuleRuntime create(Path directory, Assets assets, LongSupplier clock)throws IOException {
        return create(directory,assets,clock,true);
    }
    static RuleRuntime create(Path directory, Assets assets, LongSupplier clock,boolean enabled)throws IOException {
        return create(directory,assets,clock,enabled,true);
    }
    static RuleRuntime create(Path directory, Assets assets, LongSupplier clock,boolean enabled,boolean advertising)throws IOException {
        Files.createDirectories(directory);
        final PublicKey key;
        try {key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(read(assets,"experimental-public.der",1024)));}
        catch(GeneralSecurityException e){throw new IOException("Invalid experimental key",e);}
        SecurityFeedCoordinator.Download local=(url,m)->{
            if(!ENDPOINT.equals(url))throw new IOException("Unexpected experimental endpoint");
            return read(assets,"experimental-domains.txt",m.length());
        };
        RuleRuntime runtime=new RuleRuntime(directory,SOURCE,ENDPOINT,key,clock,local);
        runtime.initializeSecurityChoice(enabled);
        runtime.initializeAdvertisingChoice(advertising);
        // Seed only an empty store; never overwrite or reset a persisted rollback floor.
        try {
            SecurityFeedStore store=new SecurityFeedStore(directory,SOURCE,key);
            if(store.floor()==0) {
                SecurityManifestWire.Declaration d=SecurityManifestWire.decode(read(assets,"experimental-manifest.txt",SecurityManifestWire.MAX_BYTES));
                new SecurityFeedCoordinator(directory,SOURCE,ENDPOINT,key,java.util.Collections.emptySet(),java.util.Collections.emptySet(),clock,local)
                    .update(d.source,d.sequence,d.expires,d.length,d.digest(),d.signature());
            }
        } catch(InterruptedIOException cancelled){throw cancelled;}
        catch(IOException unavailable){RuleParser.checkInterrupted(); /* baseline remains available, status unavailable */}
        return runtime;
    }
}
