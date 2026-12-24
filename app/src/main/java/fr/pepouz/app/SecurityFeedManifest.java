package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Objects;

/** Experimental signed manifest contract. Trust anchor and rollback floor must be supplied locally. */
final class SecurityFeedManifest {
    /** The family is local policy, never selected by a downloaded declaration. The
     * legacy security header and bytes remain unchanged for existing signed records. */
    enum Family {
        SECURITY("pepouze.security-feed.v1"), ADVERTISING("pepouze.advertising-feed.v1");
        final String header;
        Family(String header){this.header=header;}
    }
    // Provisional admission window, in wall-clock milliseconds. This is a limit on
    // remaining validity, not proof of issuance time or a trustworthy device clock.
    static final long MAX_REMAINING_MS = 7L * 24 * 60 * 60 * 1000;
    static final long ADS_MAX_REMAINING_MS = 30L * 24 * 60 * 60 * 1000;
    static void requireFresh(long expires,long now)throws IOException {
        requireFresh(Family.SECURITY,expires,now);
    }
    static void requireFresh(Family family,long expires,long now)throws IOException {
        if(family==null || now<0 || expires<=now || expires-now>(family==Family.ADVERTISING?ADS_MAX_REMAINING_MS:MAX_REMAINING_MS))
            throw new IOException("Security feed outside permitted validity window");
    }
    private final Family family;
    private final String source;
    private final long sequence, expires;
    private final int length;
    private final byte[] digest;

    private SecurityFeedManifest(Family family,String source,long sequence,long expires,int length,byte[] digest) {
        this.family=family;this.source=source; this.sequence=sequence; this.expires=expires; this.length=length; this.digest=digest.clone();
    }
    static byte[] canonical(String source,long sequence,long expires,int length,byte[] digest) throws IOException {
        return canonical(Family.SECURITY,source,sequence,expires,length,digest);
    }
    static byte[] canonical(Family family,String source,long sequence,long expires,int length,byte[] digest) throws IOException {
        if(family==null||source==null || !source.matches("[a-z0-9][a-z0-9-]{0,63}") || sequence<=0 || expires<=0 ||
                length<=0 || length>SecurityDomainFeed.MAX_BYTES || digest==null || digest.length!=32)
            throw new IOException("Invalid security manifest fields");
        StringBuilder hex=new StringBuilder(64);
        for(byte b:digest){hex.append(Character.forDigit((b & 255) >>> 4,16));hex.append(Character.forDigit(b & 15,16));}
        return (family.header+"\n"+source+"\n"+sequence+"\n"+expires+"\n"+length+"\n"+hex+"\n").getBytes(StandardCharsets.US_ASCII);
    }
    static SecurityFeedManifest verify(String expectedSource, PublicKey trustedKey, long floor, long now,
            String source,long sequence,long expires,int length,byte[] digest,byte[] signature) throws IOException {
        return verify(Family.SECURITY,expectedSource,trustedKey,floor,now,source,sequence,expires,length,digest,signature);
    }
    static SecurityFeedManifest verify(Family family,String expectedSource, PublicKey trustedKey, long floor, long now,
            String source,long sequence,long expires,int length,byte[] digest,byte[] signature) throws IOException {
        if(family==null||!Objects.equals(expectedSource,source) || trustedKey==null || floor<0 || now<0 || sequence<=floor || expires<=now ||
                signature==null || signature.length==0 || signature.length>512 || digest==null)
            throw new IOException("Untrusted, expired or stale security manifest");
        byte[] snapshot=digest.clone();
        byte[] message=canonical(family,source,sequence,expires,length,snapshot);
        try {
            Signature verifier=Signature.getInstance("SHA256withRSA");
            if(!(trustedKey instanceof java.security.interfaces.RSAPublicKey) || ((java.security.interfaces.RSAPublicKey)trustedKey).getModulus().bitLength()<2048)
                throw new IOException("Invalid security trust anchor");
            verifier.initVerify(trustedKey); verifier.update(message);
            if(!verifier.verify(signature.clone())) throw new IOException("Invalid security manifest signature");
        } catch(GeneralSecurityException e){throw new IOException("Security manifest verification failed",e);}
        return new SecurityFeedManifest(family,source,sequence,expires,length,snapshot);
    }
    /** Equality of the complete authenticated declaration, not just its sequence or digest. */
    boolean sameRecord(SecurityFeedManifest other){
        return other!=null&&family==other.family&&source.equals(other.source)&&sequence==other.sequence&&expires==other.expires
                &&length==other.length&&MessageDigest.isEqual(digest,other.digest);
    }
    Family family(){return family;}
    String source(){return source;}
    long sequence(){return sequence;}
    long expires(){return expires;}
    int length(){return length;}
    byte[] digest(){return digest.clone();}
}
