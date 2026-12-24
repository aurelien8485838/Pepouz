package fr.pepouz.app;

public final class CrashExitWindowTest {
    private static int checks;
    private static void check(boolean ok) { checks++; if (!ok) throw new AssertionError("check " + checks); }
    private static CrashExitWindow.Exit e(long t, int r) { return new CrashExitWindow.Exit(t,r); }
    private static CrashExitWindow.Counts classify(CrashExitWindow.Exit... es) {
        return CrashExitWindow.classify(es,100,200,300);
    }
    public static void main(String[] args) {
        var c=classify(e(300,4),e(299,5),e(298,6),e(200,4),e(100,5));
        check(c.javaCount==1 && c.nativeCount==1);
        c=classify(); check(c.javaCount==0 && c.nativeCount==0);
        check(classify(e(301,4))==null); check(classify(e(250,4),e(251,5))==null);
        check(classify(e(0,4))==null); check(classify((CrashExitWindow.Exit)null)==null);
        check(CrashExitWindow.classify(null,100,200,300)==null);
        check(CrashExitWindow.classify(new CrashExitWindow.Exit[0],0,200,300)==null);
        check(CrashExitWindow.classify(new CrashExitWindow.Exit[0],201,200,300)==null);
        check(CrashExitWindow.classify(new CrashExitWindow.Exit[0],100,200,199)==null);
        c=classify(e(250,4),e(250,5)); check(c.javaCount==1 && c.nativeCount==1);
        c=CrashExitWindow.classify(new CrashExitWindow.Exit[]{e(2,4),e(1,5)},1,1,CrashReports.LOCAL_TTL_MS+2);
        check(c.javaCount==0 && c.nativeCount==0);
        var full=new CrashExitWindow.Exit[CrashExitWindow.LIMIT];
        java.util.Arrays.fill(full,e(250,4)); check(classify(full)==null);
        full[full.length-1]=e(200,5); c=classify(full); check(c.javaCount==63 && c.nativeCount==0);
        check(classify(new CrashExitWindow.Exit[65])==null);
        for(int reason=0;reason<32;reason++) { c=classify(e(250,reason)); check(c.javaCount==(reason==4?1:0) && c.nativeCount==(reason==5?1:0)); }
        System.out.println("Crash exit window: "+checks+" assertions OK");
    }
}
