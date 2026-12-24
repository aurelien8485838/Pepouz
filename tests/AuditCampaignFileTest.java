package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
public final class AuditCampaignFileTest {
    static int checks;
    static void ok(boolean b){checks++;if(!b)throw new AssertionError("check "+checks);}
    static AuditComparison.Campaign read(String s)throws IOException{return AuditCampaignFile.decode(new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8)));}
    static void reject(String s)throws IOException{try{read(s);throw new AssertionError("accepted invalid data");}catch(IOException expected){checks++;}}
    public static void main(String[] args)throws Exception{
        SelfTest.Report r=new SelfTest.Report();r.add("MEM-PSS",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.INFO,"private details");r.metric("MEM-PSS",123);r.add("TEST-A",SelfTest.Status.PASS,"secret");
        AuditComparison.Campaign c=new AuditComparison.Campaign("audit-52-v1","private context",true,r);
        byte[] bytes=AuditCampaignFile.encode(c);String s=new String(bytes,StandardCharsets.UTF_8);
        ok(!s.contains("private")&&!s.contains("secret"));AuditComparison.Campaign d=read(s);
        ok(d.entries.size()==2);ok(d.metrics.get("MEM-PSS")==123);ok(!d.complete&&d.context.isEmpty());
        ok(AuditComparison.compare(d,c).stream().allMatch(x->x.change==AuditComparison.Change.NOT_COMPARABLE));
        ok(AuditMetrics.compare(d,c,true).stream().allMatch(x->x.delta==null));
        for(String bad:new String[]{"",s.replace("v1\n","v2\n"),s.substring(0,s.length()-1),s+"TEST-A\tSYNTHETIC\tPASS\t-\n",s.replace("123","-1"),s.replace("123","9223372036854775808"),s.replace("123","0123"),s.replace("LIVE_SNAPSHOT","SYNTHETIC"),s.replace("INFO","PASS"),s.replace("MEM-PSS","UNKNOWN"),s.replace("TEST-A","../BAD"),s.replace("TEST-A","É"),s.replace("PASS","UNKNOWN"),s.replace("\n","\r\n"),s.replace("TEST-A","TEST-A\u0000"),s+"\n"})reject(bad);
        byte[] large=new byte[AuditCampaignFile.LIMIT+1];Arrays.fill(large,(byte)'A');try{AuditCampaignFile.decode(new ByteArrayInputStream(large));throw new AssertionError();}catch(IOException expected){checks++;}
        StringBuilder many=new StringBuilder("pepouz.campaign.v1\naudit-52-v1\n");for(int i=0;i<257;i++)many.append("T-").append(i).append("\tSYNTHETIC\tPASS\t-\n");reject(many.toString());
        try{AuditCampaignFile.encode(d);throw new AssertionError();}catch(IOException expected){checks++;}
        AuditComparison.Campaign v2=new AuditComparison.Campaign("audit-52-v1","private context",true,r,"1.9.6",35);
        String v2text=new String(AuditCampaignFile.encode(v2),StandardCharsets.US_ASCII);
        AuditComparison.Campaign restored=read(v2text);
        ok(v2text.startsWith("pepouz.campaign.v2\naudit-52-v1\n1.9.6\t35\n"));
        ok(restored.version.equals("1.9.6")&&restored.versionCode==35&&!restored.complete&&restored.context.isEmpty());
        ok(d.version.isEmpty()&&d.versionCode==0);
        ok(!v2text.contains("private")&&!v2text.contains("secret"));
        for(String bad:new String[]{"1.9.6\t0","1.9.6\t035","1.9.6\t2147483648","=evil\t35","\t35","1.9.6\t35\tmore","1.9.6\t-1"})reject(v2text.replace("1.9.6\t35",bad));
        ok(AuditComparison.compare(restored,v2).stream().allMatch(x->x.change==AuditComparison.Change.NOT_COMPARABLE));
        try{Thread.currentThread().interrupt();read(s);throw new AssertionError("accepted interrupted import");}catch(InterruptedIOException expected){ok(Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        System.out.println("AuditCampaignFileTest: "+checks+" assertions OK");
    }
}
