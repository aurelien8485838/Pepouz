package fr.pepouz.app;

import android.content.Context;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** VPN, UI and diagnostics share a single confirmed process-local view. */
final class AppExclusions {
    private static volatile AppExclusionStore store;
    private static AppExclusionFile file(Context context){return new AppExclusionFile(context.getNoBackupFilesDir().toPath().resolve("app-exclusions-v1"));}
    private static Set<String> legacy(Context context){
        try{return context.getSharedPreferences("bp",0).getStringSet("excluded_apps",Collections.emptySet());}
        catch(ClassCastException invalid){return Collections.emptySet();}
    }
    private static AppExclusionStore store(Context context){
        AppExclusionStore result=store;
        if(result==null)synchronized(AppExclusions.class){
            result=store;
            if(result==null){
                AppExclusionFile storage=file(context);
                storage.cleanTemps();
                Set<String> initial=new HashSet<>(storage.read(legacy(context)));
                initial.remove(context.getPackageName());
                store=result=new AppExclusionStore(initial);
            }
        }
        return result;
    }
    static Set<String> current(Context context){return store(context).current();}
    static boolean save(Context context,Set<String> expected,Set<String> next){
        Set<String> clean=new HashSet<>(next);clean.remove(context.getPackageName());
        return store(context).save(expected,clean,value->{
            // Retire fallback before publishing a newer choice. If removal fails, do not publish.
            // First preserve the current confirmed selection so a failed new write cannot lose it.
            android.content.SharedPreferences prefs=context.getSharedPreferences("bp",0);
            AppExclusionFile storage=file(context);
            if(prefs.contains("excluded_apps")){
                if(!storage.write(expected))return false;
            }
            if(!prefs.edit().remove("excluded_apps").commit())return false;
            return storage.write(value);
        });
    }
}
