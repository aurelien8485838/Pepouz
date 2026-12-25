package fr.pepouz.app;

import android.app.Activity;
import android.app.Application;
import android.os.Bundle;

/** Tracks visible Pépouz’ activities; no activity is retained by the sampler. */
public final class PepouzApp extends Application implements Application.ActivityLifecycleCallbacks {
    private MemoryProbe memoryProbe;
    private EnduranceProbe enduranceProbe;
    private AdvertisingCounter advertisingCounter;
    @Override public void onCreate(){super.onCreate();
        // As many reusable connections as simultaneous questions (Android keeps five otherwise): no new handshake after each burst.
        System.setProperty("http.maxConnections","8");
        advertisingCounter=LocalAdvertisingCounter.open(this);if(BuildConfig.DEBUG){memoryProbe=new MemoryProbe();enduranceProbe=new EnduranceProbe(this);registerActivityLifecycleCallbacks(this);}}
    AdvertisingCounter advertisingCounter(){return advertisingCounter;}
    EnduranceProbe enduranceProbe(){return enduranceProbe;}
    MemoryProbe memoryProbe(){return memoryProbe;}
    @Override public void onActivityStarted(Activity a){if(BuildConfig.DEBUG&&memoryProbe!=null)memoryProbe.started();}
    @Override public void onActivityStopped(Activity a){if(BuildConfig.DEBUG&&memoryProbe!=null)memoryProbe.stopped();}
    @Override public void onActivityCreated(Activity a,Bundle b){}
    @Override public void onActivityResumed(Activity a){}
    @Override public void onActivityPaused(Activity a){}
    @Override public void onActivitySaveInstanceState(Activity a,Bundle b){}
    @Override public void onActivityDestroyed(Activity a){}
}
