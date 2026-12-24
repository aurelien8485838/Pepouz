package fr.pepouz.app;
public final class AuditCampaignTest {
    private static void require(boolean value){if(!value)throw new AssertionError();}
    public static void main(String[] args)throws Exception{
        AuditCampaign gate=new AuditCampaign();require(gate.acquire());require(gate.busy());
        java.util.concurrent.atomic.AtomicBoolean admitted=new java.util.concurrent.atomic.AtomicBoolean(true);
        Thread contender=new Thread(()->admitted.set(gate.acquire()));contender.start();contender.join();require(!admitted.get());
        require(!gate.acquire());gate.release();require(!gate.busy());require(gate.acquire());gate.release();
        SelfTest.Report r=new SelfTest.Report();require(AuditCampaign.summary(r,false,false).contains("incomplète"));
        for(int i=0;i<52;i++)r.add("test"+i,SelfTest.Status.SKIP,"non exécuté");
        require(AuditCampaign.summary(r,false,false).contains("Non exécutés : 52"));
        require(!AuditCampaign.complete(r));require(AuditCampaign.summary(r,false,false).contains("incomplète"));
        SelfTest.Report real=new SelfTest.Report();
        RuleParser.Parsed rules=RuleParser.parseBoth(java.nio.file.Files.newInputStream(java.nio.file.Paths.get("app/src/main/assets/domains.txt")));
        SelfTest.offline(real,rules,rules.deny::contains);SelfTest.benchmarks(real);SelfTest.network(real,q->{throw new AssertionError();},()->0,false);
        for(int f:new int[]{4,6})for(String mode:new String[]{"MULTI","PIPELINE"})real.add("JNI-IP"+f+"-"+mode,SelfTest.Status.SKIP,"Host only");
        for(String id:("MEM-PSS MEM-JAVA MEM-NATIVE SEC-FILTER-SOURCE SEC-FILTER-AGE SEC-INDEX SEC-EXCLUSIONS SEC-BACKUP SEC-CLEARTEXT STAB-VPN STAB-SESSION STAB-DNS STAB-PACKETS").split(" "))real.add(id,SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.SKIP,"Host only");
        require(AuditCampaign.complete(real));
        for(SelfTest.Report.Entry target:real.snapshot()){
            SelfTest.Report wrong=new SelfTest.Report(), unknown=new SelfTest.Report(), duplicate=new SelfTest.Report();
            for(SelfTest.Report.Entry e:real.snapshot()){
                wrong.add(e.id,e.id.equals(target.id)?(e.scope==SelfTest.Scope.SYNTHETIC?SelfTest.Scope.LIVE_SNAPSHOT:SelfTest.Scope.SYNTHETIC):e.scope,e.status,e.detail);
                unknown.add(e.id.equals(target.id)?"UNKNOWN":e.id,e.scope,e.status,e.detail);
                duplicate.add(e.id.equals(target.id)?(target.id.equals("FILTER-BUILTIN")?"FILTER-EXCEPTION":"FILTER-BUILTIN"):e.id,e.scope,e.status,e.detail);
            }
            require(!AuditCampaign.complete(wrong));require(!AuditCampaign.complete(unknown));require(!AuditCampaign.complete(duplicate));
        }
        require(AuditCampaign.summary(r,true,false).contains("annulée"));
        require(AuditCampaign.summary(r,false,true).contains("erreur interne"));
        for(int mask=0;mask<64;mask++)require(AuditCampaign.operationsBlocked((mask&1)!=0,(mask&2)!=0,(mask&4)!=0,(mask&8)!=0,(mask&16)!=0,(mask&32)!=0)==(mask!=0));
        require(AuditCampaign.delta(10,12).equals("2"));require(AuditCampaign.delta(12,10).equals("N/A"));require(AuditCampaign.delta(-1,10).equals("N/A"));require(AuditCampaign.delta(Long.MAX_VALUE,Long.MAX_VALUE).equals("N/A"));require(AuditCampaign.delta(0,Long.MAX_VALUE).equals("N/A"));require(AuditCampaign.delta(0,0).equals("0"));
        System.out.println("AuditCampaignTest OK");
    }
}
