package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.RSAPublicKey;

/** Qualification-only root-signed delegation. Not connected to active runtime.
 * The caller must supply independently trusted root and checkpoint, never remote values.
 * This narrow canonical representation is distinct from Pépouz’ Filter Lab's JSON rehearsal. */
final class DelegatedFeedTrust {
    private static final String HEADER="pepouze.feed-delegation.v1";
    private static final String SCOPED_HEADER="pepouze.feed-delegation.v2";
    private static final long MAX_SCOPE_MS=90L*24*60*60*1000;
    private static final long MAX_GENERATIONS=8;
    /** V3: the root no longer fixes the list itself. Any list it covers must also pass ListLimits on the phone. */
    private static final String OPEN_HEADER="pepouze.feed-delegation.v3";
    private static final long MAX_OPEN_MS=1100L*24*60*60*1000, MAX_OPEN_GENERATIONS=5000;
    private static final byte[] OPEN=new byte[32];
    private final SecurityFeedManifest.Family family;
    private final String source;
    private final PublicKey key;
    private final long epoch, floor, issued, expires;
    private final byte[] rootPin, scopedDigest;
    private final long minimum, maximum;
    // Scoped trust only: the pinned root and the exact signed mandate it authenticated.
    private final PublicKey root;
    private final byte[] mandate;
    static final int MAX_MANDATE_BYTES=2049;
    private DelegatedFeedTrust(SecurityFeedManifest.Family family,String source,PublicKey key,long epoch,long floor,long issued,long expires,byte[] rootPin){
        this(family,source,key,epoch,floor,issued,expires,rootPin,null,0,0,null,null);
    }
    private DelegatedFeedTrust(SecurityFeedManifest.Family family,String source,PublicKey key,long epoch,long floor,long issued,long expires,byte[] rootPin,byte[] digest,long minimum,long maximum,PublicKey root,byte[] mandate){
        this.root=root;this.mandate=mandate;
        this.family=family;this.source=source;this.key=key;this.epoch=epoch;this.floor=floor;this.issued=issued;this.expires=expires;this.rootPin=rootPin.clone();
        this.scopedDigest=digest==null?null:digest.clone();this.minimum=minimum;this.maximum=maximum;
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
        if(previous==null||(previous.scopedDigest!=null&&scopedDigest==null)||family!=previous.family||!source.equals(previous.source)||
                !MessageDigest.isEqual(rootPin,previous.rootPin)||previous.epoch==Long.MAX_VALUE||
                epoch!=previous.epoch+1||issued<previous.issued||now<issued||now>=expires||
                acceptedFloor<0||floor<Math.max(previous.floor,acceptedFloor)||
                rsa(key).getModulus().equals(rsa(previous.key).getModulus()))
            throw new IOException("Invalid delegated rotation");
    }
    /** Parse the exact bounded canonical wire produced by Pépouz’ Filter Lab. The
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

    /** V2 is a separate, Ads-only contract matching Pépouz’ Filter Lab's root-signed
     * unchanged-corpus scope. Never interpret a V1 envelope as V2. */
    static byte[] canonicalV2(SecurityFeedManifest.Family family,String source,PublicKey key,long epoch,
            long floor,long issued,long expires,byte[] digest,long minimum,long maximum)throws IOException{
        rsa(key);
        // The empty digest is the mark of an open mandate: no list can have it, and it can never pass for a fixed one.
        boolean open=digest!=null&&java.util.Arrays.equals(digest,OPEN);
        if(family!=SecurityFeedManifest.Family.ADVERTISING||!"adaway".equals(source)||epoch<=0||floor<0||
                issued<0||expires<=issued||expires-issued>(open?MAX_OPEN_MS:MAX_SCOPE_MS)||
                digest==null||digest.length!=32||minimum<=floor||maximum<minimum||maximum-minimum>=(open?MAX_OPEN_GENERATIONS:MAX_GENERATIONS))
            throw new IOException("Invalid scoped delegation fields");
        try{
            return ((open?OPEN_HEADER:SCOPED_HEADER)+"\n"+family.header+"\n"+source+"\n"+epoch+"\n"+floor+"\n"+issued+"\n"+expires+"\n"+
                hex(hash(key.getEncoded()))+"\n"+hex(digest)+"\n"+minimum+"\n"+maximum+"\n").getBytes(StandardCharsets.US_ASCII);
        }catch(GeneralSecurityException e){throw new IOException(e);}
    }
    private static byte[] unhex(String value)throws IOException{
        if(!value.matches("[0-9a-f]{64}"))throw new IOException("Invalid scoped digest");
        byte[] out=new byte[32];
        for(int i=0;i<32;i++)out[i]=(byte)Integer.parseInt(value.substring(i*2,i*2+2),16);
        return out;
    }
    static DelegatedFeedTrust decodeV2(SecurityFeedManifest.Family family,String source,PublicKey key,
            PublicKey root,byte[] rootPin,byte[] checkpoint,byte[] message,byte[] signature,long now)throws IOException{
        return decodeScoped(family,source,key,root,rootPin,checkpoint,message,signature,now,true);
    }
    /** Authenticate a build-pinned envelope for reading the store and retaining
     * its floor even outside the validity window. Feed admission remains timed
     * in requireScope/verifyFeed; this cannot authorize an expired feed. */
    static DelegatedFeedTrust decodeV2ForStore(SecurityFeedManifest.Family family,String source,PublicKey key,
            PublicKey root,byte[] rootPin,byte[] checkpoint,byte[] message,byte[] signature)throws IOException{
        return decodeScoped(family,source,key,root,rootPin,checkpoint,message,signature,0,false);
    }
    private static DelegatedFeedTrust decodeScoped(SecurityFeedManifest.Family family,String source,PublicKey key,
            PublicKey root,byte[] rootPin,byte[] checkpoint,byte[] message,byte[] signature,long now,boolean requireFresh)throws IOException{
        if(message==null||message.length==0||message.length>1024||rootPin==null||rootPin.length!=32||
                checkpoint==null||checkpoint.length!=32||signature==null||signature.length<256||signature.length>512||
                rsa(root).getModulus().equals(rsa(key).getModulus()))
            throw new IOException("Invalid scoped delegation envelope");
        byte[] snapshot=message.clone();
        for(byte v:snapshot)if(v!='\n'&&(v<32||v>126))throw new IOException("Invalid scoped character");
        String[] fields=new String(snapshot,StandardCharsets.US_ASCII).split("\n",-1);
        if(fields.length!=12||!SCOPED_HEADER.equals(fields[0])&&!OPEN_HEADER.equals(fields[0])||family==null||!family.header.equals(fields[1])||
                !fields[2].equals(source)||!fields[11].isEmpty())
            throw new IOException("Invalid scoped delegation envelope");
        try{
            long epoch=Long.parseLong(fields[3]),floor=Long.parseLong(fields[4]),issued=Long.parseLong(fields[5]),
                expires=Long.parseLong(fields[6]),minimum=Long.parseLong(fields[9]),maximum=Long.parseLong(fields[10]);
            byte[] digest=unhex(fields[8]);
            if((requireFresh&&(now<issued||now>=expires))||!java.util.Arrays.equals(snapshot,
                    canonicalV2(family,source,key,epoch,floor,issued,expires,digest,minimum,maximum)))
                throw new IOException("Noncanonical or expired scoped delegation");
            if(!MessageDigest.isEqual(rootPin,hash(root.getEncoded()))||!MessageDigest.isEqual(checkpoint,hash(snapshot)))
                throw new IOException("Scoped delegation differs from independent checkpoint");
            Signature verifier=Signature.getInstance("SHA256withRSA");
            verifier.initVerify(root);verifier.update(snapshot);
            if(!verifier.verify(signature.clone()))throw new IOException("Invalid scoped delegation signature");
            return new DelegatedFeedTrust(family,source,key,epoch,floor,issued,expires,rootPin,digest,minimum,maximum,root,
                    (new String(snapshot,StandardCharsets.US_ASCII)+hex(signature)+"\n").getBytes(StandardCharsets.US_ASCII));
        }catch(NumberFormatException|GeneralSecurityException e){throw new IOException("Scoped delegation verification failed",e);}
    }

    boolean scoped(){return scopedDigest!=null;}
    boolean open(){return scoped()&&java.util.Arrays.equals(scopedDigest,OPEN);}

    /** Canonical scope followed by its root signature in one bounded line. */
    byte[] mandate()throws IOException{
        if(!scoped())throw new IOException("Scoped mandate required");
        return mandate.clone();
    }
    /** Authenticate another mandate for the same root, source and delegated key.
     * The build-pinned root signature is the authority, so no build checkpoint is
     * needed for later mandates. Timeless: use is still bounded by verifyFeed. */
    DelegatedFeedTrust decodeMandate(byte[] wire)throws IOException{
        if(!scoped()||wire==null||wire.length==0||wire.length>MAX_MANDATE_BYTES)throw new IOException("Invalid mandate size");
        byte[] snapshot=wire.clone();
        int end=snapshot.length-1,start=end;
        while(start>0&&snapshot[start-1]!='\n')start--;
        int digits=end-start;
        if(snapshot[end]!='\n'||start==0||digits<512||digits>1024||digits%2!=0)throw new IOException("Invalid mandate envelope");
        byte[] signature=new byte[digits/2];
        for(int i=0;i<signature.length;i++)signature[i]=(byte)(nibble(snapshot[start+2*i])<<4|nibble(snapshot[start+2*i+1]));
        byte[] message=java.util.Arrays.copyOf(snapshot,start);
        try{
            DelegatedFeedTrust decoded=decodeV2ForStore(family,source,key,root,rootPin,hash(message),message,signature);
            if(decoded.epoch==epoch&&!MessageDigest.isEqual(decoded.checkpointIdentity(),checkpointIdentity()))
                throw new IOException("Conflicting mandate at same epoch");
            return decoded;
        }catch(GeneralSecurityException e){throw new IOException(e);}
    }
    private static int nibble(byte v)throws IOException{
        if(v>='0'&&v<='9')return v-'0';
        if(v>='a'&&v<='f')return v-'a'+10;
        throw new IOException("Invalid mandate signature encoding");
    }
    boolean newerThan(DelegatedFeedTrust other){return epoch>other.epoch;}
    /** One-way succession: a replayed, sideways or loosened mandate is refused. */
    void requireSuccessorOf(DelegatedFeedTrust previous)throws IOException{
        if(previous==null||!scoped()||!previous.scoped()||family!=previous.family||!source.equals(previous.source)||
                !MessageDigest.isEqual(rootPin,previous.rootPin)||!MessageDigest.isEqual(key.getEncoded(),previous.key.getEncoded())||
                epoch<=previous.epoch||issued<previous.issued||floor<previous.floor)
            throw new IOException("Mandate does not succeed current trust");
    }
    /** Exact pre-download question; an unauthenticated declaration is never admitted. */
    boolean admits(SecurityManifestWire.Declaration declaration,long now){
        try{verifyFeed(declaration,0,now);return true;}catch(IOException refused){return false;}
    }
    void requireDirectMigration(PublicKey prior,long acceptedFloor)throws IOException{
        if(!scoped()||acceptedFloor<0||floor<acceptedFloor||rsa(prior).getModulus().equals(rsa(key).getModulus()))
            throw new IOException("Invalid direct-to-scoped migration");
        try{
            if(MessageDigest.isEqual(rootPin,hash(prior.getEncoded())))throw new IOException("Direct key reused as root");
        }catch(GeneralSecurityException e){throw new IOException(e);}
    }
    private void requireCorpusAndSequence(long sequence,byte[] digest)throws IOException{
        if(scoped()&&(sequence<minimum||sequence>maximum||digest==null||!open()&&!MessageDigest.isEqual(scopedDigest,digest)))
            throw new IOException("Feed exceeds signed corpus or sequence scope");
    }
    /** Timeless authenticated store check: expired records retain the floor,
     * but a correctly signed out-of-scope record cannot establish a floor. */
    void requireRecordScope(SecurityFeedManifest manifest)throws IOException{
        if(manifest==null||manifest.family()!=family||!source.equals(manifest.source())||
                manifest.sequence()<=floor||manifest.expires()>expires)
            throw new IOException("Stored feed outside delegated scope");
        requireCorpusAndSequence(manifest.sequence(),manifest.digest());
    }

    byte[] checkpointIdentity()throws IOException{
        try{
            return hash(scoped()?canonicalV2(family,source,key,epoch,floor,issued,expires,scopedDigest,minimum,maximum):
                canonical(family,source,key,epoch,floor,issued,expires));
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
        requireRecordScope(manifest);
        if(now<issued||now>=expires)throw new IOException("Stored feed outside delegated validity");
        SecurityFeedManifest.requireFresh(family,manifest.expires(),now);
    }
    SecurityFeedManifest verifyFeed(SecurityManifestWire.Declaration declaration,long externalFloor,long now)throws IOException{
        if(declaration==null||declaration.family!=family||externalFloor<0||now<issued||now>=expires||declaration.expires>expires)
            throw new IOException("Feed outside delegated scope");
        requireCorpusAndSequence(declaration.sequence,declaration.digest());
        SecurityFeedManifest.requireFresh(family,declaration.expires,now);
        return SecurityFeedManifest.verify(family,source,key,Math.max(floor,externalFloor),now,
                declaration.source,declaration.sequence,declaration.expires,declaration.length,declaration.digest(),declaration.signature());
    }
}
