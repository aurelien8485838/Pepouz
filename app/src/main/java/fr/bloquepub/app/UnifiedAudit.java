package fr.bloquepub.app;

import java.util.HashSet;
import java.util.Set;

/** Unified diagnostic scope. Historical 52-entry comparison protocol remains unchanged. */
final class UnifiedAudit {
    static final String[] MEMORY_KEYS={"summary.code","summary.stack","summary.graphics","summary.private-other","summary.system","summary.total-swap"};
    static final int EXPECTED=52+16+6+6+3;
    private static final Set<String> CYBER_IDS=new HashSet<>(java.util.Arrays.asList("CYBER-PARSE","CYBER-PARSE-REJECT","CYBER-FILTER","CYBER-EXCEPTION","CYBER-EXPIRY","CYBER-CACHE","CYBER-SIGNATURE","CYBER-SIGNATURE-REJECT","CYBER-SEQUENCE","CYBER-INTEGRITY","CYBER-REFRESH-RECOVERY","CYBER-STORE-REOPEN","CYBER-STORE-CORRUPTION","CYBER-STORE-RECOVERY","CYBER-BENCH-MERGE","CYBER-BENCH-LOOKUP"));
    private static final Set<String> DEVICE_IDS=new HashSet<>(java.util.Arrays.asList("DEVICE-LOCK","DEVICE-PATCH","DEVICE-ENCRYPTION","DEVICE-ADMIN","DEVICE-ACCESSIBILITY","DEVICE-ADB"));
    private static final Set<String> LIMIT_IDS=new HashSet<>(java.util.Arrays.asList("LIMIT-TUN","LIMIT-ENDURANCE","LIMIT-RESTART"));
    private UnifiedAudit(){}
    static void observe(SelfTest.Report r,String id,DeviceSecurityCheck.Finding f){
        r.add(id,SelfTest.Scope.LIVE_SNAPSHOT,Thread.currentThread().isInterrupted()?SelfTest.Status.SKIP:
            f.state==DeviceSecurityCheck.State.UNKNOWN?SelfTest.Status.SKIP:f.state==DeviceSecurityCheck.State.REVIEW?SelfTest.Status.WARN:SelfTest.Status.INFO,f.detail);
    }
    static void memory(SelfTest.Report r,String key,String value){
        if(!java.util.Arrays.asList(MEMORY_KEYS).contains(key))throw new IllegalArgumentException("Unknown memory category");
        boolean cancelled=Thread.currentThread().isInterrupted();
        Long parsed=cancelled?null:MemoryAudit.parse(value);
        String id="MEM-DETAIL-"+key;
        if(parsed!=null)r.metric(id,parsed);
        r.add(id,SelfTest.Scope.LIVE_SNAPSHOT,parsed==null?SelfTest.Status.SKIP:SelfTest.Status.INFO,
            cancelled?"Annulé":parsed==null?"Indisponible":key+"="+parsed+" Kio; catégories non additives");
    }
    static void limits(SelfTest.Report r){
        r.add("LIMIT-TUN",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.SKIP,"Trafic d'une autre application via TUN non testé automatiquement");
        r.add("LIMIT-ENDURANCE",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.SKIP,"Endurance 24 h et surconsommation batterie comparative non démontrées");
        r.add("LIMIT-RESTART",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.SKIP,"Redémarrage et changements physiques de réseau non provoqués");
    }
    static boolean complete(SelfTest.Report r){
        if(r==null||r.snapshot().size()!=EXPECTED)return false;
        SelfTest.Report base=new SelfTest.Report();
        Set<String> ids=new HashSet<>();
        int c=0,d=0,m=0,l=0;
        for(SelfTest.Report.Entry e:r.snapshot()){
            if(!ids.add(e.id)||e.status==null)return false;
            if(e.id.startsWith("CYBER-")){if(e.scope!=SelfTest.Scope.SYNTHETIC||!CYBER_IDS.contains(e.id))return false;c++;}
            else if(e.id.startsWith("DEVICE-")){if(e.scope!=SelfTest.Scope.LIVE_SNAPSHOT||!DEVICE_IDS.contains(e.id))return false;d++;}
            else if(e.id.startsWith("MEM-DETAIL-")){if(e.scope!=SelfTest.Scope.LIVE_SNAPSHOT||!java.util.Arrays.asList(MEMORY_KEYS).contains(e.id.substring("MEM-DETAIL-".length())))return false;m++;}
            else if(e.id.startsWith("LIMIT-")){if(e.scope!=SelfTest.Scope.LIVE_SNAPSHOT||e.status!=SelfTest.Status.SKIP||!LIMIT_IDS.contains(e.id))return false;l++;}
            else base.add(e.id,e.scope,e.status,e.detail);
        }
        return c==16&&d==6&&m==6&&l==3&&AuditCampaign.complete(base);
    }
    static String summary(SelfTest.Report r,boolean cancelled,boolean baseComplete){
        return (cancelled?"Diagnostic annulé":!baseComplete||!complete(r)?"Diagnostic incomplet":"Diagnostic terminé")+" — "+r.snapshot().size()+" / "+EXPECTED+" entrées.\nRéussis : "+r.pass+" · Échecs : "+r.fail+"\nNon vérifiés : "+r.skip+" · À vérifier : "+r.warn+"\nInformations : "+r.info+"\nLes résultats ne constituent pas une certification de sécurité.";
    }
}
