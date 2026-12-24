package fr.pepouz.app;

import java.util.*;

/** Numeric observations only; never a performance verdict from a single pair. */
final class AuditMetrics {
    enum Unit { NS_P50, KIB }
    enum Reason { AVAILABLE, INCOMPLETE, UNKNOWN_CONTEXT, DIFFERENT_CONTEXT, DIFFERENT_PROTOCOL, MISSING, INVALID_STATUS }
    static final class Row {
        final String id; final Unit unit; final Long before,after,delta; final Reason reason;
        Row(String id,Unit unit,Long before,Long after,Reason reason){
            this.id=id;this.unit=unit;this.before=before;this.after=after;this.reason=reason;
            delta=reason==Reason.AVAILABLE?after-before:null;
        }
    }
    static Unit unit(String id){
        switch(id){
            case "BENCH-FILTER-BLOCK": case "BENCH-FILTER-ALLOW": case "BENCH-FILTER-EXCEPTION":
            case "BENCH-DNS-PARSE": case "BENCH-CACHE-HIT": case "BENCH-CACHE-MISS":
            case "BENCH-INDEX-BUILD": case "BENCH-UDP-IP4": case "BENCH-UDP-IP6": case "BENCH-TCP-FRAME":
                return Unit.NS_P50;
            case "MEM-PSS": case "MEM-JAVA": case "MEM-NATIVE": return Unit.KIB;
            default: return null;
        }
    }
    static List<Row> compare(AuditComparison.Campaign a, AuditComparison.Campaign b, boolean conditionsConfirmed){
        Reason common=!a.complete||!b.complete?Reason.INCOMPLETE:
            !conditionsConfirmed||a.context.trim().isEmpty()||b.context.trim().isEmpty()||a.protocol.trim().isEmpty()||b.protocol.trim().isEmpty()?Reason.UNKNOWN_CONTEXT:
            !a.protocol.equals(b.protocol)?Reason.DIFFERENT_PROTOCOL:!a.context.equals(b.context)?Reason.DIFFERENT_CONTEXT:null;
        Set<String> ids=new LinkedHashSet<>(a.entries.keySet());ids.addAll(b.entries.keySet());
        ids.addAll(a.metrics.keySet());ids.addAll(b.metrics.keySet());
        List<Row> rows=new ArrayList<>();
        for(String id:ids){
            Unit unit=unit(id);
            if(unit==null)continue;
            Long x=a.metrics.get(id),y=b.metrics.get(id);
            SelfTest.Report.Entry e=a.entries.get(id),f=b.entries.get(id);
            SelfTest.Scope scope=unit==Unit.KIB?SelfTest.Scope.LIVE_SNAPSHOT:SelfTest.Scope.SYNTHETIC;
            Reason reason=common!=null?common:x==null||y==null?Reason.MISSING:
                e==null||f==null||e.scope!=scope||f.scope!=scope||e.status!=SelfTest.Status.INFO||f.status!=SelfTest.Status.INFO?Reason.INVALID_STATUS:Reason.AVAILABLE;
            rows.add(new Row(id,unit,x,y,reason));
        }
        return Collections.unmodifiableList(rows);
    }
}
