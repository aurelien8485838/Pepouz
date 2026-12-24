package fr.pepouz.app;
public final class AuditMetricsTest {
    static int checks;
    static void check(boolean ok){if(!ok)throw new AssertionError("check "+checks);checks++;}
    static AuditComparison.Campaign c(String protocol,String context,boolean complete,Long value,SelfTest.Status status){
        SelfTest.Report r=new SelfTest.Report();r.add("MEM-PSS",SelfTest.Scope.LIVE_SNAPSHOT,status,"ignored");if(value!=null)r.metric("MEM-PSS",value);return new AuditComparison.Campaign(protocol,context,complete,r);
    }
    public static void main(String[] args)throws Exception{
        AuditComparison.Campaign a=c("1","same",true,100L,SelfTest.Status.INFO);
        for(SelfTest.Status status:SelfTest.Status.values())for(boolean confirmed:new boolean[]{true,false})for(boolean complete:new boolean[]{true,false}){
            AuditMetrics.Row row=AuditMetrics.compare(a,c("1","same",complete,80L,status),confirmed).get(0);
            boolean valid=confirmed&&complete&&status==SelfTest.Status.INFO;
            check(valid?Long.valueOf(-20).equals(row.delta):row.delta==null);
        }
        check(AuditMetrics.compare(a,c("2","same",true,0L,SelfTest.Status.INFO),true).get(0).delta==null);
        check(AuditMetrics.compare(a,c("1","other",true,0L,SelfTest.Status.INFO),true).get(0).delta==null);
        check(AuditMetrics.compare(a,c("1","same",true,null,SelfTest.Status.SKIP),true).get(0).reason==AuditMetrics.Reason.MISSING);
        check(AuditMetrics.compare(a,c("1","same",true,0L,SelfTest.Status.INFO),true).get(0).delta==-100L);
        SelfTest.Report r=new SelfTest.Report();SelfTest.benchmarks(r);check(r.metrics().size()==10);
        SelfTest.Report m=new SelfTest.Report();MemoryAudit.run(m,()->new String[]{"0","42",null});check(m.metrics().size()==2&&m.metrics().get("MEM-PSS")==0L);
        AuditComparison.Campaign missing=c("1","same",true,null,SelfTest.Status.SKIP);
        check(AuditMetrics.compare(missing,missing,true).get(0).reason==AuditMetrics.Reason.MISSING);
        check(AuditMetrics.compare(a,c("1","same",true,Long.MAX_VALUE,SelfTest.Status.INFO),true).get(0).delta==Long.MAX_VALUE-100);
        check(AuditMetrics.compare(c("1","same",true,Long.MAX_VALUE,SelfTest.Status.INFO),a,true).get(0).delta==100-Long.MAX_VALUE);
        AuditComparison.Campaign bc=new AuditComparison.Campaign("1","same",true,r);
        for(AuditMetrics.Row row:AuditMetrics.compare(bc,bc,true))check(row.unit==AuditMetrics.Unit.NS_P50&&row.delta==0L);
        SelfTest.Report invalid=new SelfTest.Report();invalid.add("MEM-PSS",SelfTest.Status.INFO,"wrong scope");invalid.metric("MEM-PSS",1L);
        check(AuditMetrics.compare(a,new AuditComparison.Campaign("1","same",true,invalid),true).get(0).reason==AuditMetrics.Reason.INVALID_STATUS);
        check(AuditMetrics.compare(a,c("1","",true,1L,SelfTest.Status.INFO),true).get(0).reason==AuditMetrics.Reason.UNKNOWN_CONTEXT);
        boolean rejected=false;try{m.metric("MEM-PSS",3L);}catch(IllegalArgumentException ex){rejected=true;}check(rejected);
        AuditComparison.Campaign snapshot=new AuditComparison.Campaign("1","same",true,m);m.metric("MEM-NATIVE",3L);check(!snapshot.metrics.containsKey("MEM-NATIVE"));
        System.out.println("AuditMetricsTest: "+checks+" assertions OK");
    }
}
