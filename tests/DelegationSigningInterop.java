package fr.bloquepub.app;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/** Disposable Python/OpenSSL -> Android Java wire compatibility test. */
public final class DelegationSigningInterop {
    private static byte[] read(String s)throws IOException{return Files.readAllBytes(Path.of(s));}
    private static byte[] hash(byte[] b)throws Exception{return MessageDigest.getInstance("SHA-256").digest(b);}
    private static PublicKey key(String p)throws Exception{return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(read(p)));}
    public static void main(String[] args)throws Exception{
        PublicKey root=key(args[0]),delegate=key(args[1]);
        byte[] message=read(args[2]),signature=read(args[3]),wire=read(args[4]),body=read(args[5]);
        var family=SecurityFeedManifest.Family.valueOf(args[6]);
        if(!Arrays.equals(message,DelegatedFeedTrust.canonical(family,"synthetic",delegate,1,1,100,300)))
            throw new AssertionError("Delegation canonical bytes differ");
        // Test fixture only: production pins must be obtained independently.
        byte[] rootPin=hash(root.getEncoded()),checkpoint=hash(message);
        var trust=DelegatedFeedTrust.verify(family,"synthetic",delegate,root,rootPin,1,1,100,300,100,checkpoint,signature);
        var manifest=trust.verifyFeed(SecurityManifestWire.decode(family,wire),1,100);
        if(manifest.sequence()!=2||manifest.expires()!=200||manifest.length()!=body.length||!MessageDigest.isEqual(manifest.digest(),hash(body)))
            throw new AssertionError("Delegated feed identity differs");
        signature[0]^=1;
        try{
            DelegatedFeedTrust.verify(family,"synthetic",delegate,root,rootPin,1,1,100,300,100,checkpoint,signature);
            throw new AssertionError("Tampered delegation accepted");
        }catch(IOException expected){}
        System.out.println("Python/OpenSSL -> Java delegated "+family+" verified");
    }
}
