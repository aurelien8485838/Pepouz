package fr.bloquepub.app;
public final class UnifiedAuditTest {
    public static void main(String[] args){
        SelfTest.Report a=new SelfTest.Report(),b=new SelfTest.Report();
        b.add("CYBER-X",SelfTest.Status.FAIL,"synthetic");a.merge(b);
        if(a.fail!=1||a.snapshot().size()!=1||UnifiedAudit.complete(a))throw new AssertionError();
        UnifiedAudit.observe(a,"DEVICE-LOCK",DeviceSecurityCheck.lock(false));
        UnifiedAudit.observe(a,"DEVICE-ADB",DeviceSecurityCheck.usbDebugging(null));
        UnifiedAudit.memory(a,"summary.graphics","42");
        UnifiedAudit.memory(a,"summary.system","invalid");
        UnifiedAudit.limits(a);
        if(a.warn!=1||a.skip!=5||a.info!=1||!a.json().contains("LIMIT-ENDURANCE"))throw new AssertionError(a.text());
        System.out.println("UnifiedAuditTest OK");
    }
}
