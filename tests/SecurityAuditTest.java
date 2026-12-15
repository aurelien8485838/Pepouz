package fr.bloquepub.app;
import java.util.*;
public final class SecurityAuditTest {
    private static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args)throws Exception{
        FilterIndex index=new FilterIndex(Set.of("example.test","other.test"),Set.of("allow.test"));
        SecurityAudit.FilterSample f=new SecurityAudit.FilterSample(index,true,true);
        SelfTest.Report r=new SelfTest.Report();
        SecurityAudit.run(r,()->f,()->100L,()->200L,()->0,()->false,()->false);
        check(r.pass==3&&r.info==3&&r.fail==0&&r.text().contains("âge ms=100"));
        check(r.text().contains("Non configurée : aucune source approuvée"));
        r=new SelfTest.Report();SecurityAudit.run(r,()->f,()->201L,()->200L,()->2,()->true,()->true);
        check(r.skip==1&&r.warn==1&&r.fail==2);
        r=new SelfTest.Report();SecurityAudit.run(r,()->new SecurityAudit.FilterSample(index,true,false),()->100L,()->200L,()->0,()->false,()->false);
        check(r.warn==1&&r.skip==1);
        r=new SelfTest.Report();SecurityAudit.run(r,()->null,()->null,()->0,()->null,()->null,()->null);check(r.skip==6);
        r=new SelfTest.Report();SecurityAudit.run(r,()->{throw new IllegalStateException("private.example");},()->null,()->0,()->null,()->null,()->null);check(r.skip==6&&!r.text().contains("private.example"));
        r=new SelfTest.Report();Thread.currentThread().interrupt();SecurityAudit.run(r,()->{throw new AssertionError();},()->{throw new AssertionError();},()->{throw new AssertionError();},()->{throw new AssertionError();},()->{throw new AssertionError();},()->{throw new AssertionError();});check(r.skip==6);Thread.interrupted();
        check(new FilterIndex(Set.of(),Set.of()).auditSample());
        Set<String> many=new HashSet<>();for(int i=0;i<1000;i++)many.add("d"+i+".test");
        check(new FilterIndex(many,Set.of("allow.test")).auditSample());
        int[] calls={0};r=new SelfTest.Report();
        SecurityAudit.run(r,()->calls[0]++==0?f:new SecurityAudit.FilterSample(new FilterIndex(Set.of(),Set.of()),true,true),()->100L,()->200L,()->0,()->false,()->false);
        check(r.skip==1&&r.pass==3);
        calls[0]=0;r=new SelfTest.Report();SecurityAudit.run(r,()->f,()->100L+calls[0]++,()->200L,()->0,()->false,()->false);check(r.skip==1);
        r=new SelfTest.Report();SecurityAudit.run(r,()->new SecurityAudit.FilterSample(index,false,false),()->100L,()->200L,()->0,()->false,()->false);check(r.skip==3);

        calls[0]=0;r=new SelfTest.Report();
        SecurityAudit.run(r,()->calls[0]++==0?f:new SecurityAudit.FilterSample(index,true,true,SecurityRulePublication.Protection.EXPIRED),()->100L,()->200L,()->0,()->false,()->false);
        check(r.skip==1); // A change in protection status makes the age observation non-comparable.
        r=new SelfTest.Report();SecurityAudit.run(r,()->new SecurityAudit.FilterSample(index,true,true,SecurityRulePublication.Protection.EXPIRED),()->100L,()->200L,()->0,()->false,()->false);
        check(r.text().contains("liste expirée"));

        // Signed freshness is independent of the historical unsigned refresh timestamp.
        var family=SecurityFeedManifest.Family.ADVERTISING;
        var generator=java.security.KeyPairGenerator.getInstance("RSA");generator.initialize(2048);
        var key=generator.generateKeyPair();byte[] digest=new byte[32];
        var signer=java.security.Signature.getInstance("SHA256withRSA");
        signer.initSign(key.getPrivate());signer.update(SecurityFeedManifest.canonical(family,"synthetic",1,1000,12,digest));
        var manifest=SecurityFeedManifest.verify(family,"synthetic",key.getPublic(),0,200,"synthetic",1,1000,12,digest,signer.sign());
        var active=new SecurityAudit.FilterSample(index,true,true,SecurityRulePublication.Protection.NOT_CONFIGURED,SecurityRulePublication.AdvertisingProtection.ACTIVE,manifest);
        r=new SelfTest.Report();SecurityAudit.run(r,()->active,()->0L,()->200L,()->0,()->false,()->false);
        check(r.info==3&&r.skip==0&&r.text().contains("validité restante ms=800"));
        check(r.text().contains("renouvellement distant non attestés"));
        r=new SelfTest.Report();SecurityAudit.run(r,()->active,()->0L,()->1000L,()->0,()->false,()->false);
        check(r.warn==1&&r.text().contains("hors fenêtre de validité"));
        for(var state:new SecurityRulePublication.AdvertisingProtection[]{SecurityRulePublication.AdvertisingProtection.EXPIRED,SecurityRulePublication.AdvertisingProtection.CLOCK_INVALID,SecurityRulePublication.AdvertisingProtection.UNAVAILABLE}){
            var unavailable=new SecurityAudit.FilterSample(index,true,false,SecurityRulePublication.Protection.NOT_CONFIGURED,state,null);
            r=new SelfTest.Report();SecurityAudit.run(r,()->unavailable,()->0L,()->200L,()->0,()->false,()->false);
            check(r.warn==2&&r.skip==0);
        }
        var disabled=new SecurityAudit.FilterSample(index,true,false,SecurityRulePublication.Protection.NOT_CONFIGURED,SecurityRulePublication.AdvertisingProtection.DISABLED,null);
        r=new SelfTest.Report();SecurityAudit.run(r,()->disabled,()->0L,()->200L,()->0,()->false,()->false);
        check(r.skip==1&&r.warn==0);
        calls[0]=0;r=new SelfTest.Report();SecurityAudit.run(r,()->calls[0]++==0?active:disabled,()->0L,()->200L,()->0,()->false,()->false);
        check(r.skip==1&&r.text().contains("modifié pendant la mesure"));

        java.lang.reflect.Field deny=FilterIndex.class.getDeclaredField("deny");deny.setAccessible(true);Object packed=deny.get(index);java.lang.reflect.Field offsets=packed.getClass().getDeclaredField("offsets");offsets.setAccessible(true);((int[])offsets.get(packed))[1]=-1;
        check(!index.auditSample());
        r=new SelfTest.Report();SecurityAudit.run(r,()->f,()->100L,()->200L,()->0,()->false,()->false);check(r.fail==1);
        System.out.println("SecurityAuditTest OK");
    }
}
