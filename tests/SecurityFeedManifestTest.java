package fr.pepouz.app;
import java.io.IOException;
import java.security.*;
import java.util.Arrays;

public final class SecurityFeedManifestTest {
    static int checks;
    interface Attempt {void run()throws Exception;}
    static void ok(boolean b){if(!b)throw new AssertionError("manifest "+checks);checks++;}
    static void reject(Attempt a)throws Exception{try{a.run();throw new AssertionError("accepted manifest");}catch(IOException e){checks++;}}
    public static void main(String[] args)throws Exception{
        KeyPairGenerator gen=KeyPairGenerator.getInstance("RSA");gen.initialize(2048);KeyPair k=gen.generateKeyPair(), other=gen.generateKeyPair();
        byte[] hash=new byte[32];hash[0]=42;
        Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(k.getPrivate());signer.update(SecurityFeedManifest.canonical("synthetic",2,200,12,hash));byte[] sig=signer.sign();
        SecurityFeedManifest m=SecurityFeedManifest.verify("synthetic",k.getPublic(),1,100,"synthetic",2,200,12,hash,sig);
        ok(m.source().equals("synthetic"));ok(m.sequence()==2);ok(m.expires()==200);ok(m.length()==12);ok(Arrays.equals(m.digest(),hash));m.digest()[0]=0;ok(m.digest()[0]==42);
        reject(()->SecurityFeedManifest.verify("other",k.getPublic(),1,100,"synthetic",2,200,12,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",other.getPublic(),1,100,"synthetic",2,200,12,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),2,100,"synthetic",2,200,12,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),1,200,"synthetic",2,200,12,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),1,100,"synthetic",3,200,12,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),1,100,"synthetic",2,201,12,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),1,100,"synthetic",2,200,13,hash,sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),1,100,"synthetic",2,200,12,new byte[32],sig));
        reject(()->SecurityFeedManifest.verify("synthetic",k.getPublic(),1,100,"synthetic",2,200,12,hash,new byte[513]));
        reject(()->SecurityFeedManifest.canonical("bad\nsource",2,200,12,hash));
        reject(()->SecurityFeedManifest.canonical("synthetic",2,200,SecurityDomainFeed.MAX_BYTES+1,hash));
        reject(()->SecurityFeedManifest.canonical("synthetic",0,200,12,hash));
        hash[0]=0;ok(m.digest()[0]==42);
        long limit=SecurityFeedManifest.MAX_REMAINING_MS;
        SecurityFeedManifest.requireFresh(100+limit,100);ok(true);
        SecurityFeedManifest.requireFresh(Long.MAX_VALUE,Long.MAX_VALUE-1);ok(true);
        reject(()->SecurityFeedManifest.requireFresh(101+limit,100));
        reject(()->SecurityFeedManifest.requireFresh(Long.MAX_VALUE,0));
        reject(()->SecurityFeedManifest.requireFresh(100,100));
        reject(()->SecurityFeedManifest.requireFresh(100,-1));
        long adsLimit=SecurityFeedManifest.ADS_MAX_REMAINING_MS;
        SecurityFeedManifest.requireFresh(SecurityFeedManifest.Family.ADVERTISING,100+adsLimit,100);ok(true);
        reject(()->SecurityFeedManifest.requireFresh(SecurityFeedManifest.Family.ADVERTISING,101+adsLimit,100));
        reject(()->SecurityFeedManifest.requireFresh(SecurityFeedManifest.Family.SECURITY,100+adsLimit,100));
        reject(()->SecurityFeedManifest.requireFresh(SecurityFeedManifest.Family.ADVERTISING,100,100));
        System.out.println("SecurityFeedManifest: "+checks+" assertions OK");
    }
}
