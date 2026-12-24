package fr.pepouz.app;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Strict transport envelope; decoding does not authenticate the declaration. */
final class SecurityManifestWire {
    static final int MAX_BYTES = 2048;
    static final class Declaration {
        final SecurityFeedManifest.Family family;
        final String source;
        final long sequence, expires;
        final int length;
        private final byte[] digest, signature;
        private Declaration(SecurityFeedManifest.Family family,String source,long sequence,long expires,int length,byte[] digest,byte[] signature) {
            this.family=family;this.source=source;this.sequence=sequence;this.expires=expires;this.length=length;
            this.digest=digest.clone();this.signature=signature.clone();
        }
        byte[] digest(){return digest.clone();}
        byte[] signature(){return signature.clone();}
    }
    static byte[] encode(String source,long sequence,long expires,int length,byte[] digest,byte[] signature)throws IOException {
        return encode(SecurityFeedManifest.Family.SECURITY,source,sequence,expires,length,digest,signature);
    }
    static byte[] encode(SecurityFeedManifest.Family family,String source,long sequence,long expires,int length,byte[] digest,byte[] signature)throws IOException {
        if(signature==null || signature.length<256 || signature.length>512)throw new IOException("Invalid signature length");
        byte[] canonical=SecurityFeedManifest.canonical(family,source,sequence,expires,length,digest);
        StringBuilder text=new StringBuilder(new String(canonical,StandardCharsets.US_ASCII));
        for(byte b:signature){text.append(Character.forDigit((b&255)>>>4,16));text.append(Character.forDigit(b&15,16));}
        return text.append('\n').toString().getBytes(StandardCharsets.US_ASCII);
    }
    static Declaration decode(byte[] input)throws IOException {
        return decode(SecurityFeedManifest.Family.SECURITY,input);
    }
    /** The expected family must be pinned by the caller, never inferred from wire bytes. */
    static Declaration decode(SecurityFeedManifest.Family family,byte[] input)throws IOException {
        if(family==null||input==null||input.length==0||input.length>MAX_BYTES)throw new IOException("Invalid manifest envelope size");
        byte[] bytes=input.clone();
        for(byte b:bytes)if(b!='\n'&&(b<32||b>126))throw new IOException("Invalid manifest envelope character");
        String[] fields=new String(bytes,StandardCharsets.US_ASCII).split("\n",-1);
        if(fields.length!=8||!fields[0].equals(family.header)||!fields[7].isEmpty())throw new IOException("Invalid manifest envelope format");
        try {
            long sequence=Long.parseLong(fields[2]),expires=Long.parseLong(fields[3]);
            int length=Integer.parseInt(fields[4]);
            byte[] digest=hex(fields[5],32,32),signature=hex(fields[6],256,512);
            if(!Arrays.equals(bytes,encode(family,fields[1],sequence,expires,length,digest,signature)))throw new IOException("Noncanonical manifest envelope");
            return new Declaration(family,fields[1],sequence,expires,length,digest,signature);
        }catch(NumberFormatException e){throw new IOException("Invalid manifest number",e);}
    }
    private static byte[] hex(String s,int min,int max)throws IOException {
        if(s.length()%2!=0||s.length()/2<min||s.length()/2>max||!s.matches("[0-9a-f]+"))throw new IOException("Invalid manifest hex");
        byte[] out=new byte[s.length()/2];
        for(int i=0;i<out.length;i++)out[i]=(byte)Integer.parseInt(s.substring(2*i,2*i+2),16);
        return out;
    }
}
