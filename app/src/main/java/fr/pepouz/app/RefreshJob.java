package fr.pepouz.app;
import android.app.job.*;
import android.content.*;
import java.util.concurrent.*;
import static fr.pepouz.app.RefreshPlan.*;
public final class RefreshJob extends JobService {
    private final RefreshQueue executor=new RefreshQueue();
    private final java.util.Map<Integer,FutureTask<?>> running=new java.util.HashMap<>();
    private final android.os.Handler main=new android.os.Handler(android.os.Looper.getMainLooper());
    /** This application is excluded from its own tunnel. While that tunnel is up, Android 15 compares the job with it,
     * finds no usable network and never starts the job: filters would no longer be renewed. During the protection
     * the condition is therefore dropped; every task already handles an absent network, and an application is
     * downloaded only on a network observed as unmetered. */
    private static int network(boolean unmetered){
        return DnsVpn.active||DnsVpn.recovering?JobInfo.NETWORK_TYPE_NONE:unmetered?JobInfo.NETWORK_TYPE_UNMETERED:JobInfo.NETWORK_TYPE_ANY;
    }
    /** The protection has just started or stopped: the waiting jobs take the condition that suits. */
    static void protectionChanged(Context context){
        final Context app=context.getApplicationContext();
        try{new Thread(()->{try{schedule(app);}catch(RuntimeException unavailable){/* the next opening schedules again */}},"bp-schedule").start();}
        catch(RuntimeException unavailable){/* the next opening schedules again */}
    }
    static synchronized void schedule(Context c){
        JobScheduler j;
        try{j=c.getSystemService(JobScheduler.class);}catch(RuntimeException unavailable){j=null;}
        ComponentName n=new ComponentName(c,RefreshJob.class);
        record(c,"filter_schedule_status",ensure(j,new JobInfo.Builder(FILTER,n).setRequiredNetworkType(network(false))
                .setPeriodic(FILTER_PERIOD_MS).setPersisted(true).build())?"":"La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");
        // Preserve six-hour Ads cadence. An additional job is installed only for a
        // locally configured signed Security feed; upstream protective DNS is not a feed.
        if(Rules.hasConfiguredSecurityFeed()){
            record(c,"security_schedule_status",ensure(j,new JobInfo.Builder(SECURITY,n).setRequiredNetworkType(network(false))
                    .setPeriodic(SECURITY_PERIOD_MS).setPersisted(true).build())?"":"La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");
        }else{
            record(c,"security_schedule_status","");
            if(j!=null)try{if(j.getPendingJob(SECURITY)!=null)j.cancel(SECURITY);}catch(RuntimeException unavailable){/* no security feed */}
        }
        record(c,"apk_schedule_status",ensure(j,new JobInfo.Builder(APK,n).setRequiredNetworkType(network(true))
                .setPeriodic(APK_PERIOD_MS).setPersisted(true).build())?"":"La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");
        // Observed on Android 16: once the process has been killed, the system no longer starts the service again.
        // A few milliseconds every quarter of an hour, batched by Android, instead of up to six hours without protection.
        if(AutoStart.requested(c))ensure(j,new JobInfo.Builder(GUARD,n).setPeriodic(GUARD_PERIOD_MS).setPersisted(true).build());
        else if(j!=null)try{j.cancel(GUARD);}catch(RuntimeException unavailable){/* the job itself checks the choice */}
        // First successful filter update, not merely first successful scheduling. Do not
        // download an APK automatically on metered networks through the manual job.
        try{
            boolean due=Rules.needsInitialFilterCheck(c);
            record(c,"initial_filter_schedule_status",!due||ensure(j,new JobInfo.Builder(FILTER_NOW,n)
                    .setRequiredNetworkType(network(false)).build())?"":"La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");
        }catch(RuntimeException unavailable){record(c,"initial_filter_schedule_status","La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");}
    }
    /** Retry filter maintenance without downloading an APK, changing user choices,
     * or touching the tunnel. Reuse the initial job and its overlap/expiry policy. */
    static boolean retryFilters(Context c){
        try{
            JobScheduler j=c.getSystemService(JobScheduler.class);
            ComponentName n=new ComponentName(c,RefreshJob.class);
            boolean scheduled=ensure(j,new JobInfo.Builder(FILTER_NOW,n).setRequiredNetworkType(network(false)).build());
            record(c,"initial_filter_schedule_status",scheduled?"":"La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");
            return scheduled;
        }catch(RuntimeException unavailable){record(c,"initial_filter_schedule_status","La mise à jour automatique est arrêtée. Redémarrez Pépouz’.");return false;}
    }
    private static boolean ensure(JobScheduler j,JobInfo job){
        if(j==null)return false;
        try{
            JobInfo waiting=j.getPendingJob(job.getId());
            return waiting!=null&&waiting.getNetworkType()==job.getNetworkType()||j.schedule(job)==JobScheduler.RESULT_SUCCESS;
        }
        catch(RuntimeException unavailable){return false;}
    }
    /** Android answers with no network when there is none, and also when it forbids it to this application for now. */
    private boolean online(){
        try{android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);return cm==null||cm.getActiveNetwork()!=null;}
        catch(RuntimeException unavailable){return true;}
    }
    private static void record(Context c,String key,String value){
        try{c.getSharedPreferences("bp",0).edit().putString(key,value).apply();}
        catch(RuntimeException unavailable){/* no success claim */}
    }
    private static volatile boolean searching;
    private static JobInfo.Builder manualJob(Context c){return new JobInfo.Builder(MANUAL,new ComponentName(c,RefreshJob.class)).setRequiredNetworkType(network(false));}
    static boolean manual(Context c){
        try{
            JobScheduler j=c.getSystemService(JobScheduler.class);
            // Only a search really under way is left alone: an automatic retry still waiting gives way to the user.
            if(searching&&j!=null&&j.getPendingJob(MANUAL)!=null)return true;
            c.getSharedPreferences("bp",0).edit().putString("refresh_status",UpdateText.SEARCHING).apply();
            if(j!=null){
                // Asked by a person who is waiting: Android 12 and later can start it at once, within its own quota.
                if(android.os.Build.VERSION.SDK_INT>=31)try{if(j.schedule(manualJob(c).setExpedited(true).build())==JobScheduler.RESULT_SUCCESS)return true;}
                catch(RuntimeException refused){/* the ordinary request follows */}
                if(j.schedule(manualJob(c).build())==JobScheduler.RESULT_SUCCESS)return true;
            }
            c.getSharedPreferences("bp",0).edit().putString("refresh_status","La vérification n’a pas démarré. Réessayez.").apply();
        }catch(RuntimeException unavailable){record(c,"refresh_status","La vérification n’a pas démarré. Réessayez.");}
        return false;
    }
    @Override public boolean onStartJob(JobParameters p){
        int id=p.getJobId();android.util.Log.w("TACHE",this.hashCode()+" debut "+p.getJobId());if(id==GUARD){AutoStart.restore(this);return false;}if(!known(id))return false;
        // Some phones end background services to save battery: put back a protection that was left on.
        if(id==FILTER)AutoStart.restore(this);
        executor.cancel(running.remove(id));
        final java.util.concurrent.FutureTask<Void> task=new java.util.concurrent.FutureTask<Void>(()->{
            boolean fail=false;android.util.Log.w("TACHE","execute "+id);
            // Measured on Android 15: without a network, each search waited for its own time limit and kept the phone awake for a minute.
            if(id!=MANUAL&&!online())throw new java.io.IOException("Aucun réseau");
            // Signed mode must never fall back to the unsigned historical download.
            if(id==SECURITY){
                try{
                    if(!Rules.maintainSigned(this,false,SecurityFeedManifest.Family.SECURITY))fail=true;
                }catch(RuntimeException unavailable){fail=true;}
            }else if(checksSigned(id)){
                try{
                    // Initialize even when overlap suppresses a legacy download. The
                    // uninitialized placeholder must not select an unsigned source.
                    boolean signed=Rules.usesSignedAdvertising(this);
                    // The initial load may clear an invalid legacy timestamp; read it afterwards.
                    long legacyLast=0;
                    if(!signed)try{legacyLast=getSharedPreferences("bp",0).getLong("filters",0);}catch(RuntimeException invalid){/* retry */}
                    if(!signed&&fetchFilters(id,legacyLast,System.currentTimeMillis())){String outcome;
                        try{Rules.refresh(this);outcome="Filtres mis à jour.";}catch(Exception e){fail=true;outcome="Les filtres n’ont pas pu être mis à jour.";}
                        if(!Thread.currentThread().isInterrupted())try{getSharedPreferences("bp",0).edit().putString("filter_status",outcome).apply();}
                        catch(RuntimeException unavailable){fail=true;}
                    }
                    RuleParser.checkInterrupted();
                    if(!Rules.maintainSigned(this,id==MANUAL))fail=true;
                }catch(java.io.InterruptedIOException cancelled){throw cancelled;}
                catch(java.io.IOException|RuntimeException unavailable){fail=true;}
            }
            RuleParser.checkInterrupted();
            // Starting or ending a pause renews the schedule: the daily search must not become an hourly one.
            if(checksApp(id)&&(id==MANUAL||appDue(getSharedPreferences("bp",0).getLong("apk_checked",0),System.currentTimeMillis()))){String outcome;
                try{outcome=Updates.check(this,()->{
                    try{
                        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
                        return cm!=null&&cm.getActiveNetwork()!=null&&!cm.isActiveNetworkMetered();
                    }catch(RuntimeException unavailable){return false;}
                });}catch(Exception e){fail=true;outcome=UpdateText.FAILED;}
                if(!Thread.currentThread().isInterrupted())try{{
                    SharedPreferences.Editor edit=getSharedPreferences("bp",0).edit().putString("apk_status",outcome);
                    // The date always belongs to the outcome written beside it.
                    if(!UpdateText.FAILED.equals(outcome))edit.putLong("apk_checked",System.currentTimeMillis());
                    edit.apply();
                }}
                catch(RuntimeException unavailable){fail=true;}
            }
            RuleParser.checkInterrupted();

            if(fail)throw new java.io.IOException("Actualisation incomplète");
            return null;
        }){
            @Override protected void done(){
                // Completion must refer to this exact execution, not a rescheduled job with the same id.
                android.util.Log.w("TACHE","fini "+id+" annule="+isCancelled());
                main.post(()->{android.util.Log.w("TACHE","retour "+id+" sien="+(running.get(id)==this));
                    if(running.get(id)!=this)return;
                    running.remove(id);
                    if(isCancelled())return;
                    boolean retry=false;
                    try{get();}catch(InterruptedException interrupted){Thread.currentThread().interrupt();retry=true;}
                    catch(ExecutionException failed){retry=true;}
                    if(id==MANUAL)searching=false;
                    if(id==MANUAL)record(RefreshJob.this,"refresh_status",retry?UpdateText.RETRY:UpdateText.DONE);
                    android.util.Log.w("TACHE","jobFinished "+id+" "+retry);jobFinished(p,retry);
                });
            }
        };
        if(id==MANUAL){searching=true;record(this,"refresh_status",UpdateText.SEARCHING);}
        running.put(id,task);executor.execute(task);return true;
    }
    @Override public boolean onStopJob(JobParameters p){android.util.Log.w("TACHE",this.hashCode()+" arret "+p.getJobId()+" raison="+(android.os.Build.VERSION.SDK_INT>=31?p.getStopReason():-1));executor.cancel(running.remove(p.getJobId()));if(p.getJobId()==MANUAL){searching=false;record(this,"refresh_status",UpdateText.RETRY);}return true;}
    @Override public void onDestroy(){android.util.Log.w("TACHE",this.hashCode()+" detruit");for(FutureTask<?> f:running.values())executor.cancel(f);running.clear();executor.shutdownNow();searching=false;super.onDestroy();}
}
