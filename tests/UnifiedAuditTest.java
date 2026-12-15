package fr.bloquepub.app;
public final class UnifiedAuditTest {
    private static void require(boolean ok){if(!ok)throw new AssertionError();}
    public static void main(String[] args)throws Exception{
        SelfTest.Report a=new SelfTest.Report(),b=new SelfTest.Report();
        b.add("CYBER-X",SelfTest.Status.FAIL,"synthetic");a.merge(b);
        if(a.fail!=1||a.snapshot().size()!=1||UnifiedAudit.complete(a))throw new AssertionError();
        UnifiedAudit.observe(a,"DEVICE-LOCK",DeviceSecurityCheck.lock(false));
        UnifiedAudit.observe(a,"DEVICE-ADB",DeviceSecurityCheck.usbDebugging(null));
        UnifiedAudit.memory(a,"summary.graphics","42");
        UnifiedAudit.memory(a,"summary.system","invalid");
        require(a.metrics().get("MEM-DETAIL-summary.graphics")==42L);
        require(!a.metrics().containsKey("MEM-DETAIL-summary.system"));
        SelfTest.Report cancelled=new SelfTest.Report();
        Thread.currentThread().interrupt();
        try{UnifiedAudit.memory(cancelled,"summary.graphics","42");require(cancelled.skip==1&&cancelled.metrics().isEmpty());}
        finally{Thread.interrupted();}
        UnifiedAudit.limits(a);
        if(a.warn!=1||a.skip!=5||a.info!=1||!a.json().contains("LIMIT-ENDURANCE"))throw new AssertionError(a.text());
        // Build the actual general and cyber suites; only Android-only observations are simulated.
        SelfTest.Report full=new SelfTest.Report();
        RuleParser.Parsed rules=RuleParser.parseBoth(java.nio.file.Files.newInputStream(java.nio.file.Paths.get("app/src/main/assets/domains.txt")));
        SelfTest.offline(full,rules,rules.deny::contains);
        SelfTest.benchmarks(full);
        SelfTest.network(full,q->{throw new AssertionError("Unexpected network");},()->0,false);
        for(int family:new int[]{4,6})for(String mode:new String[]{"MULTI","PIPELINE"})
            full.add("JNI-IP"+family+"-"+mode,SelfTest.Status.SKIP,"Host only");
        for(String id:("MEM-PSS MEM-JAVA MEM-NATIVE SEC-FILTER-SOURCE SEC-FILTER-AGE SEC-INDEX SEC-EXCLUSIONS SEC-BACKUP SEC-CLEARTEXT STAB-VPN STAB-SESSION STAB-DNS STAB-PACKETS").split(" "))
            full.add(id,SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.SKIP,"Host only");
        require(AuditCampaign.complete(full));
        java.nio.file.Path cache=java.nio.file.Files.createTempDirectory("unified-audit-host-");
        try{SelfTest.Report cyber=CyberSelfTest.run(cache);require(cyber.pass==14&&cyber.info==2);full.merge(cyber);}
        finally{java.nio.file.Files.delete(cache);}
        for(String id:new String[]{"DEVICE-LOCK","DEVICE-PATCH","DEVICE-ENCRYPTION","DEVICE-ADMIN","DEVICE-ACCESSIBILITY","DEVICE-ADB"})
            UnifiedAudit.observe(full,id,DeviceSecurityCheck.lock(true));
        for(String key:UnifiedAudit.MEMORY_KEYS)UnifiedAudit.memory(full,key,"42");
        for(String key:UnifiedAudit.MEMORY_KEYS)require(full.metrics().get("MEM-DETAIL-"+key)==42L);
        UnifiedAudit.limits(full);
        require(full.snapshot().size()==83&&UnifiedAudit.complete(full));
        require(UnifiedAudit.summary(full,false,true).contains("Diagnostic terminé"));
        for(SelfTest.Report.Entry target:full.snapshot()){
            SelfTest.Report missing=new SelfTest.Report(),unknown=new SelfTest.Report(),duplicate=new SelfTest.Report(),wrongScope=new SelfTest.Report();
            for(SelfTest.Report.Entry e:full.snapshot()){
                boolean selected=e.id.equals(target.id);
                if(!selected)missing.add(e.id,e.scope,e.status,e.detail);
                unknown.add(selected?"UNKNOWN":e.id,e.scope,e.status,e.detail);
                duplicate.add(selected?(target.id.equals("FILTER-BUILTIN")?"FILTER-EXCEPTION":"FILTER-BUILTIN"):e.id,e.scope,e.status,e.detail);
                wrongScope.add(e.id,selected?(e.scope==SelfTest.Scope.SYNTHETIC?SelfTest.Scope.LIVE_SNAPSHOT:SelfTest.Scope.SYNTHETIC):e.scope,e.status,e.detail);
            }
            require(!UnifiedAudit.complete(missing)&&!UnifiedAudit.complete(unknown)&&!UnifiedAudit.complete(duplicate)&&!UnifiedAudit.complete(wrongScope));
        }
        // Verify the exact production ZIP contains all three representations and checksums.
        AuditExport.Prepared zip=AuditExport.prepare(5,full.text(),full);
        require(zip.mime.equals("application/zip")&&zip.extension.equals(".zip"));
        java.util.Map<String,byte[]> contents=new java.util.HashMap<>();
        try(java.util.zip.ZipInputStream in=new java.util.zip.ZipInputStream(new java.io.ByteArrayInputStream(zip.bytes))){
            java.util.zip.ZipEntry e;
            while((e=in.getNextEntry())!=null)require(contents.put(e.getName(),in.readAllBytes())==null);
        }
        require(contents.size()==4);
        String manifest=new String(contents.get("SHA256SUMS.txt"),java.nio.charset.StandardCharsets.UTF_8);
        for(String name:new String[]{"rapport.txt","automatique.json","automatique.csv"})
            require(manifest.contains(AuditExport.sha256(contents.get(name))+"  "+name));
        require(new String(contents.get("automatique.json"),java.nio.charset.StandardCharsets.UTF_8).equals(full.json()));
        require(new String(contents.get("automatique.csv"),java.nio.charset.StandardCharsets.UTF_8).equals(full.csv()));
        System.out.println("UnifiedAuditTest OK — 83 entries, 332 malformed campaigns rejected, ZIP verified");
    }
}
