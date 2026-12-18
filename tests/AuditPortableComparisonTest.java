package fr.bloquepub.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
public final class AuditPortableComparisonTest {
    static int checks;
    static void ok(boolean b){checks++;if(!b)throw new AssertionError("check "+checks);}
    public static void main(String[] args)throws Exception{
        SelfTest.Report a=new SelfTest.Report();a.add("TEST-A",SelfTest.Status.PASS,"secret");a.add("MEM-PSS",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.INFO,"private");a.metric("MEM-PSS",0);
        AuditComparison.Campaign original=new AuditComparison.Campaign("audit-52-v1","secret context",true,a);
        byte[] source=AuditCampaignFile.encode(original);
        AuditExport.Prepared prepared=AuditExport.portable(original);
        ok(java.util.Arrays.equals(source,prepared.bytes));
        ok(prepared.preview.equals(new String(source,StandardCharsets.US_ASCII)));
        ok(prepared.extension.equals(".pepouz.tsv")&&prepared.mime.equals("text/plain"));
        ok(!prepared.preview.contains("secret")&&!prepared.preview.contains("private"));
        try{AuditExport.portable(null);throw new AssertionError();}catch(IOException expected){checks++;}
        SelfTest.Report b=new SelfTest.Report();b.add("TEST-A",SelfTest.Status.FAIL,"private");b.add("TEST-B",SelfTest.Status.PASS,"private");
        AuditComparison.Campaign local=new AuditComparison.Campaign("audit-52-v1","secret context",true,b);
        String result=new String(AuditPortableComparison.describe(new ByteArrayInputStream(source),local),StandardCharsets.US_ASCII);
        AuditExport.Prepared comparison=AuditExport.portableComparison(new ByteArrayInputStream(source),local);
        ok(comparison.preview.equals(result));ok(comparison.extension.equals(".comparison.tsv"));ok(java.util.Arrays.equals(comparison.bytes,result.getBytes(StandardCharsets.US_ASCII)));
        try{AuditExport.portableComparison(null,local);throw new AssertionError();}catch(IOException expected){checks++;}
        ok(result.contains("reference=UNAUTHENTICATED"));ok(result.contains("TEST-A\tSYNTHETIC\tSYNTHETIC\tPASS\tFAIL"));ok(result.contains("MEM-PSS\tLIVE_SNAPSHOT\t-\tINFO\t-\tKIB\t0\t-"));ok(result.contains("TEST-B\t-\tSYNTHETIC\t-\tPASS"));ok(!result.contains("secret")&&!result.contains("private"));ok(!result.contains("REGRESSION")&&!result.contains("delta"));
        for(AuditComparison.Campaign bad:new AuditComparison.Campaign[]{new AuditComparison.Campaign("other","",true,b),new AuditComparison.Campaign("audit-52-v1","",false,b)}){
            try{AuditPortableComparison.describe(new ByteArrayInputStream(source),bad);throw new AssertionError("accepted invalid pair");}catch(IOException expected){checks++;}
        }
        AuditComparison.Campaign prior=new AuditComparison.Campaign("audit-52-v1","",true,a,"1.9.5",34);
        AuditComparison.Campaign newer=new AuditComparison.Campaign("audit-52-v1","",true,b,"1.9.6",35);
        String cross=new String(AuditPortableComparison.describe(new ByteArrayInputStream(AuditCampaignFile.encode(prior)),newer),StandardCharsets.US_ASCII);
        ok(cross.contains("imported_version=1.9.5/34\nlocal_version=1.9.6/35\n"));
        ok(cross.contains("reference=UNAUTHENTICATED")&&!cross.contains("REGRESSION")&&!cross.contains("delta"));
        ok(result.contains("imported_version=UNKNOWN\nlocal_version=UNKNOWN\n"));
        System.out.println("AuditPortableComparisonTest: "+checks+" assertions OK");
    }
}
