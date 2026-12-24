package fr.pepouz.app;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;

public final class SecurityManifestWireTest {
    private static int checks;
    interface Action {void run()throws Exception;}
    static void ok(boolean b){if(!b)throw new AssertionError();checks++;}
    static void reject(Action a)throws Exception {try{a.run();throw new AssertionError("accepted invalid envelope");}catch(IOException expected){checks++;}}
    public static void main(String[] args)throws Exception {
        KeyPairGenerator gen=KeyPairGenerator.getInstance("RSA");gen.initialize(2048);KeyPair key=gen.generateKeyPair();
        byte[] hash=new byte[32];hash[0]=42;
        Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());signer.update(SecurityFeedManifest.canonical("synthetic",2,200,12,hash));byte[] sig=signer.sign();
        byte[] wire=SecurityManifestWire.encode("synthetic",2,200,12,hash,sig);
        SecurityManifestWire.Declaration d=SecurityManifestWire.decode(wire);
        ok(d.source.equals("synthetic")&&d.sequence==2&&d.expires==200&&d.length==12);
        ok(Arrays.equals(d.digest(),hash)&&Arrays.equals(d.signature(),sig));
        ok(SecurityFeedManifest.verify("synthetic",key.getPublic(),1,100,d.source,d.sequence,d.expires,d.length,d.digest(),d.signature()).sequence()==2);
        d.digest()[0]=0;d.signature()[0]^=1;ok(d.digest()[0]==42&&Arrays.equals(d.signature(),sig));
        String text=new String(wire,StandardCharsets.US_ASCII);
        for(String bad:new String[]{text.replace("\n2\n","\n02\n"),text.replace("\n2\n","\n+2\n"),text.replace("\n2\n","\n9223372036854775808\n"),text.replace("\n2\n","\n0\n"),text.replace("\n12\n","\n-1\n"),text.replace("2a","2A"),text.replace("\n","\r\n"),text+"\n",text.substring(0,text.length()-1),text.replace("feed.v1","feed.v2"),text.replace("synthetic","bad source"),text.replace("synthetic","synthétic")})reject(()->SecurityManifestWire.decode(bad.getBytes(StandardCharsets.UTF_8)));
        reject(()->SecurityManifestWire.decode(null));reject(()->SecurityManifestWire.decode(new byte[2049]));reject(()->SecurityManifestWire.decode(new byte[0]));
        reject(()->SecurityManifestWire.encode("synthetic",2,200,12,hash,new byte[255]));
        SecurityManifestWire.Declaration changed=SecurityManifestWire.decode(text.replace("\n2\n","\n3\n").getBytes(StandardCharsets.US_ASCII));
        reject(()->SecurityFeedManifest.verify("synthetic",key.getPublic(),1,100,changed.source,changed.sequence,changed.expires,changed.length,changed.digest(),changed.signature()));
        reject(()->new RuleRuntime().refreshSecurity(wire));
        System.out.println("SecurityManifestWire: "+checks+" assertions OK");
    }
}
