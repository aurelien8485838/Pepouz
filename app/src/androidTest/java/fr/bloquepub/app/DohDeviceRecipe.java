package fr.bloquepub.app;
import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.Bundle;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class DohDeviceRecipe extends Instrumentation {
    private boolean uiOnly;
    @Override public void onCreate(Bundle args){super.onCreate(args);uiOnly=args!=null&&"true".equals(args.getString("ui-only"));start();}
    @Override public void onStart(){
        String report;
        if(uiOnly){
            try{testLazyPages();report="PEPOUZ_LAZY_UI_ANDROID_PASS\n";}
            catch(Exception|AssertionError e){report="PEPOUZ_LAZY_UI_ANDROID_FAIL "+e.getClass().getSimpleName()+" "+e.getMessage()+"\n";}
        }else report=DohRecipe.run(getTargetContext());
        Bundle result=new Bundle();
        result.putString("stream",report);
        finish(report.contains(uiOnly?"PEPOUZ_LAZY_UI_ANDROID_PASS\n":"PEPOUZ_DOH_RECIPE_PASS\n")?-1:0,result);
    }
    private static Object field(Object target,String name)throws Exception{
        Field f=MainActivity.class.getDeclaredField(name);f.setAccessible(true);return f.get(target);
    }
    private static void require(boolean value,String label){if(!value)throw new AssertionError(label);}
    private static void select(MainActivity a,MainTab tab)throws Exception{
        Method m=MainActivity.class.getDeclaredMethod("selectTab",MainTab.class);m.setAccessible(true);m.invoke(a,tab);
    }
    private void testLazyPages()throws Exception{
        // Disposable CI installation only; no VPN consent, real traffic or user data.
        MainActivity first=(MainActivity)startActivitySync(new Intent(getTargetContext(),MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitForIdleSync();
        AtomicReference<Throwable> error=new AtomicReference<>();
        AtomicReference<MainActivity> replacement=new AtomicReference<>();
        CountDownLatch resumed=new CountDownLatch(1);
        Application app=first.getApplication();
        Application.ActivityLifecycleCallbacks callbacks=new Application.ActivityLifecycleCallbacks(){
            public void onActivityCreated(Activity a,Bundle b){}
            public void onActivityStarted(Activity a){}
            public void onActivityResumed(Activity a){if(a instanceof MainActivity&&a!=first){replacement.set((MainActivity)a);resumed.countDown();}}
            public void onActivityPaused(Activity a){}
            public void onActivityStopped(Activity a){}
            public void onActivitySaveInstanceState(Activity a,Bundle b){}
            public void onActivityDestroyed(Activity a){}
        };
        try{
            runOnMainSync(()->{
                try{
                    require(field(first,"selectedTab")==MainTab.HOME,"initial HOME");
                    require(field(first,"settings")==null&&field(first,"protectionCard")==null&&field(first,"activityCount")==null,"secondary pages not built at launch");
                    select(first,MainTab.SETTINGS);
                    Object settings=field(first,"settings");
                    require(settings!=null&&field(first,"protectionCard")==null&&field(first,"activityCount")==null,"settings only");
                    ((BrandUi.Section)field(first,"advancedSettings")).setExpanded(true);
                    select(first,MainTab.PROTECTION);
                    require(field(first,"protectionCard")!=null&&field(first,"activityCount")==null,"protection only");
                    select(first,MainTab.ACTIVITY);
                    require(field(first,"activityCount")!=null,"activity built");
                    select(first,MainTab.SETTINGS);
                    require(settings==field(first,"settings"),"visited page reused");
                    app.registerActivityLifecycleCallbacks(callbacks);
                    first.recreate();
                }catch(Throwable failure){error.set(failure);resumed.countDown();}
            });
            require(resumed.await(10,TimeUnit.SECONDS),"activity recreation");
            if(error.get()!=null)throw new AssertionError(error.get());
            waitForIdleSync();
            runOnMainSync(()->{
                try{
                    MainActivity a=replacement.get();
                    require(a!=null&&field(a,"selectedTab")==MainTab.SETTINGS,"selected page restored");
                    require(field(a,"protectionCard")!=null&&field(a,"activityCount")!=null,"visited pages restored");
                    require(((BrandUi.Section)field(a,"advancedSettings")).isExpanded(),"expanded section restored");
                    select(a,MainTab.HOME);
                    require(field(a,"selectedTab")==MainTab.HOME,"back home");
                }catch(Throwable failure){error.set(failure);}
            });
            if(error.get()!=null)throw new AssertionError(error.get());
        }finally{
            runOnMainSync(()->{app.unregisterActivityLifecycleCallbacks(callbacks);MainActivity a=replacement.get();if(a!=null)a.finish();if(!first.isDestroyed())first.finish();});
        }
    }
}
