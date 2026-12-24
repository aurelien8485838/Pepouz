package fr.pepouz.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetManager;
import java.io.File;
import java.io.IOException;

public final class LocalCrashReportStoreTest {
    private static int checks;
    static void ok(boolean b) { checks++; if (!b) throw new AssertionError("check " + checks); }
    interface Op { void run() throws IOException; }
    static void rejects(Op op) { try { op.run(); throw new AssertionError("accepted invalid snapshot"); } catch (IOException expected) { checks++; } }
    static final class Prefs implements SharedPreferences {
        String raw; boolean wrongType, fail; int commits;
        public String getString(String key,String fallback) { ok(key.equals("state_v1")); if(wrongType)throw new ClassCastException(); return raw==null?fallback:raw; }
        public boolean getBoolean(String k,boolean f){throw new AssertionError();}
        public Editor edit(){return new Editor(){
            String candidate;
            public Editor putString(String k,String v){ok(k.equals("state_v1"));candidate=v;return this;}
            public Editor putBoolean(String k,boolean v){throw new AssertionError();}
            public Editor putLong(String k,long v){throw new AssertionError();}
            public Editor remove(String k){throw new AssertionError();}
            public boolean commit(){commits++;if(fail)return false;raw=candidate;return true;}
            public void apply(){throw new AssertionError();}
        };}
    }
    static final class App extends Context {
        final Prefs prefs=new Prefs(); boolean fail;
        public File getFilesDir(){throw new AssertionError();}
        public File getCacheDir(){throw new AssertionError();}
        public AssetManager getAssets(){throw new AssertionError();}
        public SharedPreferences getSharedPreferences(String name,int mode){ok(name.equals("crash_report_policy")&&mode==0);if(fail)throw new IllegalStateException();return prefs;}
    }
    public static void main(String[] args)throws IOException {
        App app=new App(); LocalCrashReportStore store=new LocalCrashReportStore(app);
        ok(!store.read().consent);ok(app.prefs.commits==0);
        store.commit(CrashReports.State.on());ok(app.prefs.raw.equals("1:0:0:0:0"));
        CrashReports c=new CrashReports(store,b->{throw new AssertionError();},35);
        ok(!c.record(CrashReports.Kind.NATIVE_FAILURE,100));ok(c.consent(true));
        ok(c.record(CrashReports.Kind.NATIVE_FAILURE,100));ok(app.prefs.raw.equals("1:100:35:0:1"));
        ok(new LocalCrashReportStore(app).read().nativeCount==1);
        ok(c.consent(false));ok(app.prefs.raw.equals("0:0:0:0:0"));
        for(String bad:new String[]{"", "true:0:0:0:0", "1:0:0:0:1", "0:100:35:0:1", "1:100:0:1:0", "1:100:35:256:0", "1:100:35:-1:0", "1:01:35:1:0", "1:+100:35:1:0", "1:100:35:1:0:extra", "1:"+"9".repeat(100), "1:9223372036854775808:35:1:0"}) {
            app.prefs.raw=bad;rejects(store::read);
        }
        app.prefs.raw="0:0:0:0:0";app.prefs.wrongType=true;rejects(store::read);app.prefs.wrongType=false;
        app.fail=true;rejects(store::read);rejects(()->store.commit(CrashReports.State.on()));app.fail=false;
        app.prefs.fail=true;rejects(()->store.commit(CrashReports.State.on()));ok(app.prefs.raw.equals("0:0:0:0:0"));
        rejects(()->store.commit(new CrashReports.State(false,100,35,1,0)));
        System.out.println("Local crash report store (host Android doubles): "+checks+" assertions OK");
    }
}
