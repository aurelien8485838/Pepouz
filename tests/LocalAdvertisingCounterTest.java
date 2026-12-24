package fr.pepouz.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.AssetManager;
import java.io.File;
import java.util.HashMap;
import java.util.Map;

/** Host double: verify the Android adapter touches exactly one private aggregate key.
 * This is not a test of Android disk durability. */
public final class LocalAdvertisingCounterTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("local advertising store "+(checks+1));checks++;}
    private static final class Preferences implements SharedPreferences {
        final Map<String,String> values=new HashMap<>();
        int commits,applies;
        boolean fail,wrongType;
        public String getString(String key,String fallback){if(wrongType)throw new ClassCastException();return values.getOrDefault(key,fallback);}
        public boolean getBoolean(String key,boolean fallback){throw new AssertionError("unexpected boolean");}
        public Editor edit(){return new Editor(){
            String key,value;
            public Editor putString(String k,String v){key=k;value=v;return this;}
            public Editor putBoolean(String key,boolean value){throw new AssertionError("unexpected boolean");}
            public Editor putLong(String key,long value){throw new AssertionError("unexpected long");}
            public Editor remove(String key){throw new AssertionError("unexpected remove");}
            public boolean commit(){commits++;if(fail)return false;values.put(key,value);return true;}
            public void apply(){applies++;throw new AssertionError("unconfirmed async write");}
        };}
    }
    private static final class App extends Context {
        final Preferences prefs=new Preferences();boolean unavailable;
        public File getFilesDir(){throw new AssertionError("unexpected files");}
        public File getCacheDir(){throw new AssertionError("unexpected cache");}
        public AssetManager getAssets(){throw new AssertionError("unexpected assets");}
        public SharedPreferences getSharedPreferences(String name,int mode){
            if(!"advertising_counter".equals(name)||mode!=0)throw new AssertionError("wrong preference scope");
            if(unavailable)throw new IllegalStateException("unavailable");return prefs;
        }
    }
    public static void main(String[] args){
        App app=new App();AdvertisingCounter.Store store=LocalAdvertisingCounter.store(app);
        ok(store.load()==0);ok(app.prefs.values.isEmpty());ok(app.prefs.commits==0);
        ok(store.save(17));ok(app.prefs.values.size()==1);ok("17".equals(app.prefs.values.get("total")));
        ok(LocalAdvertisingCounter.store(app).load()==17);ok(app.prefs.commits==1);ok(app.prefs.applies==0);
        app.prefs.fail=true;ok(!store.save(18));ok(store.load()==17);app.prefs.fail=false;
        app.prefs.values.put("total","invalid");AdvertisingCounter bad=new AdvertisingCounter(store,(r,d)->{throw new AssertionError("unexpected schedule");});
        ok(bad.total()==AdvertisingCounter.UNAVAILABLE);ok(!bad.storageHealthy());ok("invalid".equals(app.prefs.values.get("total")));
        app.prefs.wrongType=true;bad=new AdvertisingCounter(store,(r,d)->{throw new AssertionError("unexpected schedule");});ok(bad.total()==AdvertisingCounter.UNAVAILABLE);
        app.prefs.wrongType=false;app.unavailable=true;bad=new AdvertisingCounter(store,(r,d)->{throw new AssertionError("unexpected schedule");});ok(bad.total()==AdvertisingCounter.UNAVAILABLE);
        bad.record();bad.checkpointSoon();ok(app.prefs.commits==2);
        System.out.println("Local advertising store (host Android doubles): "+checks+" assertions OK");
    }
}
