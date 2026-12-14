package fr.bloquepub.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.RSAPublicKey;

/** Qualification-only root-signed delegation. Not connected to active runtime.
 * The caller must supply independently trusted root and checkpoint, never remote values.
 * This narrow canonical representation is distinct from Filter Lab's JSON rehearsal. */
final class DelegatedFeedTrust {
    private static final String HEADER="pepouze.feed-delegation.v1";
    private final SecurityFeedManifest.Family family;
    private final String source;
    private final PublicKey key;
    private final long epoch, floor, issued, expires;
    private final byte[] rootPin;
    private DelegatedFeedTrust(SecurityFeedManifest.Family family,String source,PublicKey key,long epoch,long floor,long issued,long expires,byte[] rootPin){
        this.family=family;this.source=source;this.key=key;this.epoch=epoch;this.floor=floor;this.issued=issued;this.expires=expires;this.rootPin=rootPin.clone();
    }
    private static byte[] hash(byte[] bytes)throws GeneralSecurityException{return MessageDigest.getInstance("SHA-256").digest(bytes);}
    private static String hex(byte[] bytes){
        StringBuilder out=new StringBuilder(bytes.length*2);
        for(byte v:bytes){out.append(Character.forDigit((v&255)>>>4,16));out.append(Character.forDigit(v&15,16));}
        return out.toString();
    }
    private static RSAPublicKey rsa(PublicKey key)throws IOException{
        if(!(key instanceof RSAPublicKey))throw new IOException("RSA key required");
        RSAPublicKey r=(RSAPublicKey)key;
        if(r.getModulus().bitLength()<2048||r.getModulus().bitLength()>4096||r.getPublicExponent().signum()<=0)
            throw new IOException("Invalid RSA key");
        return r;
    }
    static byte[] canonical(SecurityFeedManifest.Family family,String source,PublicKey key,long epoch,long floor,long issued,long expires)throws IOException{
        rsa(key);
        if(family==null||source==null||!source.matches("[a-z0-9][a-z0-9-]{0,63}")||epoch<=0||floor<0||issued<0||expires<=issued)
            throw new IOException("Invalid delegation fields");
        try{
            return (HEADER+"\n"+family.header+"\n"+source+"\n"+epoch+"\n"+floor+"\n"+issued+"\n"+expires+"\n"+hex(hash(key.getEncoded()))+"\n").getBytes(StandardCharsets.US_ASCII);
        }catch(GeneralSecurityException e){throw new IOException(e);}
    }
    static DelegatedFeedTrust verify(SecurityFeedManifest.Family family,String source,PublicKey key,
            PublicKey root,byte[] rootPin,long epoch,long floor,long issued,long expires,long now,
            byte[] checkpoint,byte[] signature)throws IOException{
        if(rsa(root).getModulus().equals(rsa(key).getModulus())||rootPin==null||rootPin.length!=32||
                checkpoint==null||checkpoint.length!=32||signature==null||signature.length<256||signature.length>512||
                now<issued||now>=expires)throw new IOException("Invalid delegation trust or validity");
        byte[] message=canonical(family,source,key,epoch,floor,issued,expires);
        try{
            if(!MessageDigest.isEqual(rootPin,hash(root.getEncoded()))||!MessageDigest.isEqual(checkpoint,hash(message)))
                throw new IOException("Delegation differs from independent trust checkpoint");
            Signature verifier=Signature.getInstance("SHA256withRSA");
            verifier.initVerify(root);verifier.update(message);
            if(!verifier.verify(signature.clone()))throw new IOException("Invalid delegation signature");
        }catch(GeneralSecurityException e){throw new IOException("Delegation verification failed",e);}
        return new DelegatedFeedTrust(family,source,key,epoch,floor,issued,expires,rootPin);
    }
    /** Both delegations must have been verified against independently retained checkpoints.
     * This local transition does not establish a remote revocation history. */
    void requireRotationFrom(DelegatedFeedTrust previous,long acceptedFloor,long now)throws IOException{
        if(previous==null||family!=previous.family||!source.equals(previous.source)||
                !MessageDigest.isEqual(rootPin,previous.rootPin)||previous.epoch==Long.MAX_VALUE||
                epoch!=previous.epoch+1||issued<previous.issued||now<issued||now>=expires||
                acceptedFloor<0||floor<Math.max(previous.floor,acceptedFloor)||
                rsa(key).getModulus().equals(rsa(previous.key).getModulus()))
            throw new IOException("Invalid delegated rotation");
    }
    /** Parse the exact bounded canonical wire produced by Filter Lab. The
     * independent root and checkpoint pins must originate in local configuration. */
    static DelegatedFeedTrust decode(SecurityFeedManifest.Family family,String source,PublicKey key,
            PublicKey root,byte[] rootPin,byte[] checkpoint,byte[] message,byte[] signature,long now)throws IOException{
        if(message==null||message.length==0||message.length>1024)
            throw new IOException("Invalid delegation envelope size");
        byte[] snapshot=message.clone();
        for(byte v:snapshot)if(v!='\n'&&(v<32||v>126))throw new IOException("Invalid delegation character");
        String[] fields=new String(snapshot,StandardCharsets.US_ASCII).split("\n",-1);
        if(fields.length!=9||!HEADER.equals(fields[0])||family==null||!family.header.equals(fields[1])||
                !fields[2].equals(source)||!fields[8].isEmpty())
            throw new IOException("Invalid delegation envelope");
        try{
            long epoch=Long.parseLong(fields[3]),floor=Long.parseLong(fields[4]),
                issued=Long.parseLong(fields[5]),expires=Long.parseLong(fields[6]);
            if(!java.util.Arrays.equals(snapshot,canonical(family,source,key,epoch,floor,issued,expires)))
                throw new IOException("Noncanonical delegation envelope");
            return verify(family,source,key,root,rootPin,epoch,floor,issued,expires,now,checkpoint,signature);
        }catch(NumberFormatException e){throw new IOException("Invalid delegation number",e);}
    }

    byte[] checkpointIdentity()throws IOException{
        try{
            return hash(canonical(family,source,key,epoch,floor,issued,expires));
        }catch(GeneralSecurityException e){throw new IOException(e);}
    }
    void requireConfiguration(SecurityFeedManifest.Family expected,String expectedSource,PublicKey expectedKey)throws IOException{
        if(expected!=family||!source.equals(expectedSource)||expectedKey==null||
                !MessageDigest.isEqual(key.getEncoded(),expectedKey.getEncoded()))
            throw new IOException("Delegation differs from configured family, source or key");
    }
    SecurityFeedManifest.Family family(){return family;}
    String source(){return source;}
    PublicKey key(){return key;}
    void requireScope(SecurityFeedManifest manifest,long now)throws IOException{
        if(manifest==null||manifest.family()!=family||!source.equals(manifest.source())||
                manifest.sequence()<=floor||now<issued||now>=expires||manifest.expires()>expires)
            throw new IOException("Stored feed outside delegated scope");
        SecurityFeedManifest.requireFresh(family,manifest.expires(),now);
    }
    SecurityFeedManifest verifyFeed(SecurityManifestWire.Declaration declaration,long externalFloor,long now)throws IOException{
        if(declaration==null||declaration.family!=family||externalFloor<0||now<issued||now>=expires||declaration.expires>expires)
            throw new IOException("Feed outside delegated scope");
        SecurityFeedManifest.requireFresh(family,declaration.expires,now);
        return SecurityFeedManifest.verify(family,source,key,Math.max(floor,externalFloor),now,
                declaration.source,declaration.sequence,declaration.expires,declaration.length,declaration.digest(),declaration.signature());
    }
}
