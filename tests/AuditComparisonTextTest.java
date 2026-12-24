package fr.pepouz.app;
public final class AuditComparisonTextTest {
    public static void main(String[] args){
        SelfTest.Report a=new SelfTest.Report(),b=new SelfTest.Report();
        a.add("MEM-PSS",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.INFO,"secret detail");a.metric("MEM-PSS",100L);
        b.add("MEM-PSS",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.INFO,"secret detail");b.metric("MEM-PSS",80L);
        AuditComparison.Campaign x=new AuditComparison.Campaign("v1","same",true,a),y=new AuditComparison.Campaign("v1","same",true,b);
        String text=AuditComparisonText.render(x,y);
        if(!text.contains("delta=-20")||text.contains("secret detail")||!text.contains("aucun verdict de performance"))throw new AssertionError(text);
        text=AuditComparisonText.render(x,new AuditComparison.Campaign("v1","different",true,b));
        if(!text.contains("delta=N/A")||!text.contains("DIFFERENT_CONTEXT"))throw new AssertionError(text);
        System.out.println("AuditComparisonTextTest OK (5 assertions)");
    }
}
