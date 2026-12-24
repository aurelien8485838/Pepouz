package fr.pepouz.app;
import java.util.*;
import java.nio.file.*;
public final class CyberSelfTestTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("CyberSelfTest "+checks);checks++;}
    public static void main(String[] args)throws Exception{
        Path cache=Files.createTempDirectory("cyber-selftest-host-");
        Path unrelated=Files.write(cache.resolve("unrelated"),new byte[]{42});
        try{
        SelfTest.Report r=CyberSelfTest.run(cache);
        ok(r.pass==14&&r.info==2&&r.fail==0&&r.skip==0);
        Set<String> ids=new HashSet<>();
        for(SelfTest.Report.Entry e:r.snapshot()){ok(ids.add(e.id)&&e.scope==SelfTest.Scope.SYNTHETIC&&(e.id.startsWith("CYBER-BENCH-")?e.status==SelfTest.Status.INFO:e.status==SelfTest.Status.PASS));}
        ok(ids.size()==CyberSelfTest.EXPECTED);
        ok(ids.containsAll(Arrays.asList("CYBER-BENCH-MERGE","CYBER-BENCH-LOOKUP")));
        for(SelfTest.Report.Entry e:r.snapshot())if(e.status==SelfTest.Status.INFO){
            ok(e.detail.contains("rules=4096")&&e.detail.contains("p50_ns=")&&e.detail.contains("p95_ns=")&&e.detail.contains("p99_ns="));
            ok(e.detail.contains(e.id.endsWith("LOOKUP")?"samples=1024":"samples=8"));
        }
        ok(ids.containsAll(Arrays.asList("CYBER-SIGNATURE","CYBER-SIGNATURE-REJECT","CYBER-SEQUENCE","CYBER-INTEGRITY","CYBER-REFRESH-RECOVERY","CYBER-STORE-REOPEN","CYBER-STORE-CORRUPTION","CYBER-STORE-RECOVERY")));ok(!AuditCampaign.complete(r));
        String report=CyberSelfTest.report(r);ok(report.contains("format 1")&&report.contains("sans réseau")&&report.contains("Ne prouve"));
        ok(report.contains("fichiers synthétiques temporaires")&&report.contains("sans preuve de durabilité"));
        ok(report.contains("sans seuil de performance")&&report.contains("decisions_per_sample=4"));
        ok(report.contains("Filtrage et cache : 6 PASS / 0 INFO")&&report.contains("Mesures synthétiques : 0 PASS / 2 INFO"));
        ok(report.contains("Plan : 16 entrées ; 0 absentes ; 0 incohérentes ; 0 hors plan"));
        SelfTest.Report malformed=new SelfTest.Report();
        malformed.add("CYBER-PARSE",SelfTest.Status.PASS,"synthetic");
        malformed.add("CYBER-PARSE",SelfTest.Status.PASS,"duplicate");
        malformed.add("CYBER-BENCH-MERGE",SelfTest.Status.PASS,"wrong status");
        malformed.add("CYBER-FILTER",SelfTest.Status.INFO,"wrong status");
        malformed.add("CYBER-UNKNOWN",SelfTest.Status.PASS,"outside plan");
        String coverage=CyberSelfTest.coverage(malformed);
        ok(coverage.contains("Plan : 16 entrées ; 13 absentes ; 3 incohérentes ; 1 hors plan"));
        ok(coverage.contains("Filtrage et cache : 0 PASS / 0 INFO / 0 FAIL / 0 SKIP / 4 absents / 2 incohérents"));
        ok(CyberSelfTest.coverage(new SelfTest.Report()).contains("16 absentes"));
        ok(!report.contains("bad.example.test")&&!report.contains("ads.example.test"));
        Thread.currentThread().interrupt();try{SelfTest.Report cancelled=CyberSelfTest.run(cache);ok(cancelled.skip==CyberSelfTest.EXPECTED&&cancelled.pass==0&&cancelled.fail==0);ok(Thread.currentThread().isInterrupted());ok(CyberSelfTest.coverage(cancelled).contains("Stockage isolé : 0 PASS / 0 INFO / 0 FAIL / 3 SKIP"));}finally{Thread.interrupted();}
        ok(Arrays.equals(Files.readAllBytes(unrelated),new byte[]{42}));
        try(java.util.stream.Stream<Path> entries=Files.list(cache)){ok(entries.count()==1);}
        SelfTest.Report unavailable=CyberSelfTest.run(unrelated);
        ok(unavailable.pass==11&&unavailable.fail==3&&unavailable.skip==0&&unavailable.info==2);
        ok(CyberSelfTest.coverage(unavailable).contains("Stockage isolé : 0 PASS / 0 INFO / 3 FAIL"));
        ok(Arrays.equals(Files.readAllBytes(unrelated),new byte[]{42}));
        }finally{Files.deleteIfExists(unrelated);Files.delete(cache);}
        System.out.println("CyberSelfTest: "+checks+" assertions OK");
    }
}
