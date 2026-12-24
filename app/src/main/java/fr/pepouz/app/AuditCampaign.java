package fr.pepouz.app;

import java.util.concurrent.atomic.AtomicBoolean;

/** Process-wide admission: an interrupted worker owns the slot until it exits. */
final class AuditCampaign {
    private final AtomicBoolean busy = new AtomicBoolean();
    boolean acquire(){return busy.compareAndSet(false,true);}
    void release(){busy.set(false);}
    boolean busy(){return busy.get();}
    static boolean operationsBlocked(boolean running,boolean campaignBusy,boolean preparing,boolean preparationBusy,boolean pending,boolean writing){
        return running||campaignBusy||preparing||preparationBusy||pending||writing;
    }
    static String delta(long before,long after){return before<0||after<before||after==Long.MAX_VALUE?"N/A":Long.toString(after-before);}
    static final int EXPECTED=52;
    private static final java.util.Map<String,SelfTest.Scope> SCHEMA=new java.util.HashMap<>();
    static {
        register(SelfTest.Scope.SYNTHETIC,"FILTER-BUILTIN FILTER-EXCEPTION DNS-PARSER POLICY-0 POLICY-1 POLICY-2 POLICY-3 UDP-IP4 UDP-IP6 CACHE-TTL TCP-FRAME TCP-FALLBACK FILTER-BOUNDARY DNS-TRUNCATED-REPLY UDP-REJECT-IP4 UDP-REJECT-IP6 CACHE-ISOLATION CACHE-INVALIDATION CACHE-BOUND POLICY-RECHECK TCP-EOF TCP-PIPELINE-FRAME JNI-IP4-MULTI JNI-IP4-PIPELINE JNI-IP6-MULTI JNI-IP6-PIPELINE BENCH-FILTER-BLOCK BENCH-FILTER-ALLOW BENCH-FILTER-EXCEPTION BENCH-DNS-PARSE BENCH-CACHE-HIT BENCH-CACHE-MISS BENCH-INDEX-BUILD BENCH-UDP-IP4 BENCH-UDP-IP6 BENCH-TCP-FRAME");
        register(SelfTest.Scope.LIVE_SNAPSHOT,"FILTER-LIVE MEM-PSS MEM-JAVA MEM-NATIVE SEC-FILTER-SOURCE SEC-FILTER-AGE SEC-INDEX SEC-EXCLUSIONS SEC-BACKUP SEC-CLEARTEXT STAB-VPN STAB-SESSION STAB-DNS STAB-PACKETS");
        register(SelfTest.Scope.NETWORK_OUTSIDE_TUNNEL,"DOH-1 DOH-28");
    }
    private static void register(SelfTest.Scope scope,String ids){for(String id:ids.split(" "))if(SCHEMA.put(id,scope)!=null)throw new IllegalStateException("Duplicate audit schema ID");}
    static boolean complete(SelfTest.Report r){
        if(r==null||SCHEMA.size()!=EXPECTED)return false;
        java.util.List<SelfTest.Report.Entry> entries=r.snapshot();
        if(entries.size()!=EXPECTED)return false;
        java.util.Set<String> seen=new java.util.HashSet<>();
        for(SelfTest.Report.Entry e:entries)if(e.scope!=SCHEMA.get(e.id)||e.status==null||!seen.add(e.id))return false;
        return true;
    }
    static String summary(SelfTest.Report r, boolean cancelled, boolean failed){
        int total=r.pass+r.fail+r.skip+r.warn+r.info;
        String state=failed?"Campagne interrompue par une erreur interne":cancelled?"Campagne annulée":!complete(r)?"Campagne incomplète": "Campagne terminée";
        return state+" — "+total+" entrées sur 52 attendues.\nRéussis : "+r.pass+" · Échecs : "+r.fail+"\nNon exécutés : "+r.skip+" · Avertissements : "+r.warn+"\nInformations : "+r.info+"\nLes résultats ne constituent pas une certification de sécurité.";
    }
}
