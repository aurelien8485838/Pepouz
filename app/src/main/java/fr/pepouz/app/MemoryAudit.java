package fr.pepouz.app;

/** Bounded observation, independent of Android for deterministic host tests. */
final class MemoryAudit {
    private static final String[] KEYS={"summary.total-pss","summary.java-heap","summary.native-heap"};
    interface Source { String[] sample(); }
    static void run(SelfTest.Report report,Source source){
        String[] values=null;
        if(!Thread.currentThread().isInterrupted()){
            try{values=source.sample();}catch(RuntimeException ignored){/* no exception details in report */}
        }
        for(int i=0;i<KEYS.length;i++){
            String id=new String[]{"MEM-PSS","MEM-JAVA","MEM-NATIVE"}[i];
            boolean cancelled=Thread.currentThread().isInterrupted();
            Long value=cancelled||values==null||values.length!=KEYS.length?null:parse(values[i]);
            if(value!=null)report.metric(id,value);
            report.add(id,SelfTest.Scope.LIVE_SNAPSHOT,value==null?SelfTest.Status.SKIP:SelfTest.Status.INFO,
                cancelled?"Annulé":value==null?"Mesure indisponible":KEYS[i]+"="+value+" Kio; instantané processus, sans seuil");
        }
    }
    static Long parse(String raw){
        if(raw==null||raw.isEmpty()||raw.length()>19)return null;
        for(int i=0;i<raw.length();i++)if(raw.charAt(i)<'0'||raw.charAt(i)>'9')return null;
        try{return Long.valueOf(raw);}catch(NumberFormatException e){return null;}
    }
}
