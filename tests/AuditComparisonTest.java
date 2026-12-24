package fr.pepouz.app;

public final class AuditComparisonTest {
    static int checks;
    static void check(boolean ok){checks++;if(!ok)throw new AssertionError("check "+checks);}
    static SelfTest.Report report(SelfTest.Scope scope,SelfTest.Status status){SelfTest.Report r=new SelfTest.Report();r.add("TEST",scope,status,"detail");return r;}
    static AuditComparison.Campaign c(SelfTest.Report r,String context,boolean complete){return new AuditComparison.Campaign("v1",context,complete,r);}
    public static void main(String[] args){
        for(SelfTest.Scope scope:SelfTest.Scope.values())for(SelfTest.Status a:SelfTest.Status.values())for(SelfTest.Status b:SelfTest.Status.values()){
            AuditComparison.Change expected;
            if(a==SelfTest.Status.SKIP||b==SelfTest.Status.SKIP)expected=AuditComparison.Change.NOT_COMPARABLE;
            else if(scope!=SelfTest.Scope.SYNTHETIC||a==SelfTest.Status.INFO||b==SelfTest.Status.INFO||a==SelfTest.Status.WARN||b==SelfTest.Status.WARN)expected=AuditComparison.Change.OBSERVATION_ONLY;
            else if(a==b)expected=AuditComparison.Change.UNCHANGED;
            else expected=b==SelfTest.Status.FAIL?AuditComparison.Change.REGRESSION:AuditComparison.Change.IMPROVEMENT;
            check(AuditComparison.compare(c(report(scope,a),"same",true),c(report(scope,b),"same",true)).get(0).change==expected);
        }
        SelfTest.Report r=report(SelfTest.Scope.SYNTHETIC,SelfTest.Status.PASS);
        AuditComparison.Campaign a=c(r,"same",true);
        check(AuditComparison.compare(a,c(r,"different",true)).get(0).change==AuditComparison.Change.NOT_COMPARABLE);
        check(AuditComparison.compare(a,c(r,"same",false)).get(0).change==AuditComparison.Change.NOT_COMPARABLE);
        check(AuditComparison.compare(a,new AuditComparison.Campaign("v2","same",true,r)).get(0).change==AuditComparison.Change.NOT_COMPARABLE);
        check(AuditComparison.compare(c(r,"",true),c(r,"",true)).get(0).change==AuditComparison.Change.NOT_COMPARABLE);
        check(AuditComparison.compare(a,c(report(SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.FAIL),"same",true)).get(0).change==AuditComparison.Change.NOT_COMPARABLE);
        SelfTest.Report empty=new SelfTest.Report();
        check(AuditComparison.compare(a,c(empty,"same",true)).get(0).change==AuditComparison.Change.MISSING);
        check(AuditComparison.compare(c(empty,"same",true),a).get(0).change==AuditComparison.Change.ADDED);
        AuditComparison.Row changed=AuditComparison.compare(a,c(report(SelfTest.Scope.SYNTHETIC,SelfTest.Status.FAIL),"same",true)).get(0);
        check(changed.before==SelfTest.Status.PASS&&changed.after==SelfTest.Status.FAIL&&changed.reason==AuditComparison.Reason.VERDICT);
        check(AuditComparison.compare(a,c(empty,"same",true)).get(0).after==null);
        check(AuditComparison.compare(a,c(r,"different",true)).get(0).reason==AuditComparison.Reason.DIFFERENT_CONTEXT);
        check(AuditComparison.compare(a,c(r,"same",false)).get(0).reason==AuditComparison.Reason.INCOMPLETE_CAMPAIGN);
        check(AuditComparison.compare(a,c(report(SelfTest.Scope.SYNTHETIC,SelfTest.Status.SKIP),"same",true)).get(0).reason==AuditComparison.Reason.NOT_EXECUTED);
        check(AuditComparison.compare(a,c(report(SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.FAIL),"same",true)).get(0).reason==AuditComparison.Reason.DIFFERENT_SCOPE);
        check(AuditComparison.compare(a,new AuditComparison.Campaign("v2","same",true,r)).get(0).reason==AuditComparison.Reason.DIFFERENT_PROTOCOL);
        check(AuditComparison.compare(c(r,"",true),c(r,"",true)).get(0).reason==AuditComparison.Reason.UNKNOWN_CONTEXT);
        r.add("OTHER",SelfTest.Status.FAIL,"detail");check(a.entries.size()==1);
        r.add("TEST",SelfTest.Status.FAIL,"duplicate");boolean rejected=false;try{c(r,"same",true);}catch(IllegalArgumentException e){rejected=true;}check(rejected);
        System.out.println("AuditComparisonTest: "+checks+" assertions OK");
    }
}
