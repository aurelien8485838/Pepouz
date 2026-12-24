package fr.pepouz.app;

import java.util.*;

/** Comparison of explicit verdicts only. Never interprets free-text metrics or timings. */
final class AuditComparison {
    enum Change { REGRESSION, IMPROVEMENT, UNCHANGED, OBSERVATION_ONLY, NOT_COMPARABLE, ADDED, MISSING }
    static final class Campaign {
        final String protocol, context, version;
        final int versionCode;
        final boolean complete;
        final Map<String,SelfTest.Report.Entry> entries;
        final Map<String,Long> metrics;
        Campaign(String protocol,String context,boolean complete,SelfTest.Report report){
            this(protocol,context,complete,report,"",0);
        }
        Campaign(String protocol,String context,boolean complete,SelfTest.Report report,String version,int versionCode){
            this.version=Objects.requireNonNull(version);this.versionCode=versionCode;
            if(!validVersion(version,versionCode))throw new IllegalArgumentException("Invalid version");
            this.protocol=Objects.requireNonNull(protocol);this.context=Objects.requireNonNull(context);this.complete=complete;
            Map<String,SelfTest.Report.Entry> copy=new LinkedHashMap<>();
            for(SelfTest.Report.Entry e:report.snapshot()){
                if(e.id==null||e.id.isEmpty()||e.scope==null||e.status==null||copy.put(e.id,e)!=null)
                    throw new IllegalArgumentException("Invalid or duplicate test identifier");
            }
            entries=Collections.unmodifiableMap(copy);metrics=report.metrics();
        }
    }
    static boolean validVersion(String version,int code){
        return version.isEmpty()?code==0:code>0&&version.matches("[0-9][A-Za-z0-9.-]{0,63}");
    }
    enum Reason { VERDICT, INCOMPLETE_CAMPAIGN, UNKNOWN_CONTEXT, DIFFERENT_PROTOCOL, DIFFERENT_CONTEXT,
        ABSENT_BEFORE, ABSENT_AFTER, DIFFERENT_SCOPE, NOT_EXECUTED, NON_VERDICT }
    static final class Row {
        final String id;
        final Change change;
        final Reason reason;
        final SelfTest.Status before, after;
        Row(String id,Change change,Reason reason,SelfTest.Report.Entry a,SelfTest.Report.Entry b){
            this.id=id;this.change=change;this.reason=reason;
            before=a==null?null:a.status;after=b==null?null:b.status;
        }
    }
    static List<Row> compare(Campaign before,Campaign after){
        Reason incompatible=null;
        if(!before.complete||!after.complete)incompatible=Reason.INCOMPLETE_CAMPAIGN;
        else if(before.protocol.trim().isEmpty()||after.protocol.trim().isEmpty()||before.context.trim().isEmpty()||after.context.trim().isEmpty())incompatible=Reason.UNKNOWN_CONTEXT;
        else if(!before.protocol.equals(after.protocol))incompatible=Reason.DIFFERENT_PROTOCOL;
        else if(!before.context.equals(after.context))incompatible=Reason.DIFFERENT_CONTEXT;
        Set<String> ids=new LinkedHashSet<>(before.entries.keySet());ids.addAll(after.entries.keySet());
        List<Row> rows=new ArrayList<>();
        for(String id:ids){
            SelfTest.Report.Entry a=before.entries.get(id),b=after.entries.get(id);
            Change c;
            Reason reason=Reason.VERDICT;
            if(incompatible!=null){c=Change.NOT_COMPARABLE;reason=incompatible;}
            else if(a==null){c=Change.ADDED;reason=Reason.ABSENT_BEFORE;}
            else if(b==null){c=Change.MISSING;reason=Reason.ABSENT_AFTER;}
            else if(a.scope!=b.scope){c=Change.NOT_COMPARABLE;reason=Reason.DIFFERENT_SCOPE;}
            else if(a.status==SelfTest.Status.SKIP||b.status==SelfTest.Status.SKIP){c=Change.NOT_COMPARABLE;reason=Reason.NOT_EXECUTED;}
            else if(a.scope!=SelfTest.Scope.SYNTHETIC||a.status==SelfTest.Status.INFO||b.status==SelfTest.Status.INFO
                ||a.status==SelfTest.Status.WARN||b.status==SelfTest.Status.WARN){c=Change.OBSERVATION_ONLY;reason=Reason.NON_VERDICT;}
            else if(a.status==b.status)c=Change.UNCHANGED;
            else if(b.status==SelfTest.Status.FAIL)c=Change.REGRESSION;
            else c=Change.IMPROVEMENT;
            rows.add(new Row(id,c,reason,a,b));
        }
        return Collections.unmodifiableList(rows);
    }
}
