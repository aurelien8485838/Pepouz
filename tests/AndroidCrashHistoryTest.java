package fr.pepouz.app;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import android.os.Looper;
import java.io.IOException;
import java.util.*;

public final class AndroidCrashHistoryTest {
    private static int checks;
    private static void check(boolean b){checks++; if(!b)throw new AssertionError("check "+checks);}
    private static void refused(AndroidCrashHistory h) throws Exception {
        try {h.read(); throw new AssertionError("read accepted");}
        catch(IOException e){check(e.getCause()==null&&!e.getMessage().contains("private metadata"));}
    }
    private static ApplicationExitInfo e(long t,int r){return new ApplicationExitInfo(t,r);}
    static class Store implements CrashRecovery.Store {
        CrashRecovery.Window w; public CrashRecovery.Window read(){return w;}
        public void commit(CrashRecovery.Window next){w=next;}
    }
    public static void main(String[] args) throws Exception {
        Context c=new Context(); var h=new AndroidCrashHistory(c); var m=c.manager;
        check(c.calls==0 && m.calls==0 && h.requiresBoundaryEvidence());
        for(int api=26;api<30;api++){Build.VERSION.SDK_INT=api;refused(h);}
        check(c.calls==0); Build.VERSION.SDK_INT=30;
        Looper.main=true; refused(h); check(c.calls==0); Looper.main=false;
        m.records=List.of(e(120,4),e(110,5),e(100,6));
        var a=h.read(); check(a.length==3 && a[0].reason==4 && a[1].reason==5 && a[2].reason==0);
        check(a[0].time==120 && m.packageName.equals(c.pkg) && m.pid==0 && m.limit==64);
        m.records=null;refused(h);m.records=Collections.nCopies(65,e(100,4));refused(h);
        m.records=Arrays.asList((ApplicationExitInfo)null);refused(h);m.fail=true;refused(h);m.fail=false;
        c.manager=null;refused(h);c.manager=m;c.pkg="";refused(h);c.pkg="fr.pepouz.app.experimental";
        Store s=new Store(); List<byte[]> sent=new ArrayList<>();
        var owner=CrashRecoveryOwner.cancellable(s,h,(p,cancel)->sent.add(p),35);
        int before=m.calls; check(owner.maintain(150)==CrashRecovery.Result.DISABLED && m.calls==before);
        check(owner.confirm(100,false));
        m.records=List.of(e(120,4));check(owner.maintain(150)==CrashRecovery.Result.AMBIGUOUS && s.w.consumedThrough==100 && sent.isEmpty());
        m.records=List.of();check(owner.maintain(150)==CrashRecovery.Result.AMBIGUOUS && s.w.consumedThrough==100);
        m.records=List.of(e(120,4),e(110,5),e(100,6));check(owner.maintain(150)==CrashRecovery.Result.SENT && s.w.consumedThrough==150);
        check(sent.size()==1 && new String(sent.get(0),java.nio.charset.StandardCharsets.US_ASCII).equals("{\"schema\":1,\"versionCode\":35,\"java\":1,\"native\":1}"));
        m.records=List.of(e(160,4),e(170,5),e(100,6));check(owner.maintain(180)==CrashRecovery.Result.AMBIGUOUS && sent.size()==1);
        owner.requestWithdrawal(); before=m.calls;check(owner.maintain(180)==CrashRecovery.Result.DISABLED && m.calls==before);
        System.out.println("Android crash history (host doubles): "+checks+" assertions OK");
    }
}
