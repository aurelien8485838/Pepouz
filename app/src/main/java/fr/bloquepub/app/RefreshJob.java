package fr.bloquepub.app;
import android.app.job.*;
import android.content.*;
import java.util.concurrent.*;
import static fr.bloquepub.app.RefreshPlan.*;
public final class RefreshJob extends JobService {
    private final RefreshQueue executor=new RefreshQueue();
    private final java.util.Map<Integer,FutureTask<?>> running=new java.util.HashMap<>();
    private final android.os.Handler main=new android.os.Handler(android.os.Looper.getMainLooper());
    static void schedule(Context c){
        JobScheduler j;
        try{j=c.getSystemService(JobScheduler.class);}catch(RuntimeException unavailable){j=null;}
        ComponentName n=new ComponentName(c,RefreshJob.class);
        record(c,"filter_schedule_status",ensure(j,new JobInfo.Builder(FILTER,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(FILTER_PERIOD_MS).setPersisted(true).build())?"":"Actualisation automatique du filtre non programmée.");
        // Preserve six-hour Ads cadence. An additional job is installed only for a
        // locally configured signed Security feed; upstream protective DNS is not a feed.
        if(Rules.hasConfiguredSecurityFeed()){
            record(c,"security_schedule_status",ensure(j,new JobInfo.Builder(SECURITY,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(SECURITY_PERIOD_MS).setPersisted(true).build())?"":"Vérification horaire du filtre de sécurité non programmée.");
        }else{
            record(c,"security_schedule_status","");
            if(j!=null)try{if(j.getPendingJob(SECURITY)!=null)j.cancel(SECURITY);}catch(RuntimeException unavailable){/* no security feed */}
        }
        record(c,"apk_schedule_status",ensure(j,new JobInfo.Builder(APK,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
                .setPeriodic(APK_PERIOD_MS).setPersisted(true).build())?"":"Vérification automatique de l’application non programmée.");
        // First successful filter update, not merely first successful scheduling. Do not
        // download an APK automatically on metered networks through the manual job.
        try{
            boolean due=Rules.needsInitialFilterCheck(c);
            record(c,"initial_filter_schedule_status",!due||ensure(j,new JobInfo.Builder(FILTER_NOW,n)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())?"":"Actualisation de rattrapage non programmée.");
        }catch(RuntimeException unavailable){record(c,"initial_filter_schedule_status","Actualisation de rattrapage indisponible.");}
    }
    /** Retry filter maintenance without downloading an APK, changing user choices,
     * or touching the tunnel. Reuse the initial job and its overlap/expiry policy. */
    static boolean retryFilters(Context c){
        try{
            JobScheduler j=c.getSystemService(JobScheduler.class);
            ComponentName n=new ComponentName(c,RefreshJob.class);
            boolean scheduled=ensure(j,new JobInfo.Builder(FILTER_NOW,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build());
            record(c,"initial_filter_schedule_status",scheduled?"":"Actualisation de rattrapage non programmée.");
            return scheduled;
        }catch(RuntimeException unavailable){record(c,"initial_filter_schedule_status","Actualisation de rattrapage indisponible.");return false;}
    }
    private static boolean ensure(JobScheduler j,JobInfo job){
        if(j==null)return false;
        try{return j.getPendingJob(job.getId())!=null||j.schedule(job)==JobScheduler.RESULT_SUCCESS;}
        catch(RuntimeException unavailable){return false;}
    }
    private static void record(Context c,String key,String value){
        try{c.getSharedPreferences("bp",0).edit().putString(key,value).apply();}
        catch(RuntimeException unavailable){/* no success claim */}
    }
    static boolean manual(Context c){
        try{
            JobScheduler j=c.getSystemService(JobScheduler.class);
            if(j!=null&&j.getPendingJob(MANUAL)!=null)return true;
            c.getSharedPreferences("bp",0).edit().putString("refresh_status","Vérification programmée…").apply();
            if(ensure(j,new JobInfo.Builder(MANUAL,new ComponentName(c,RefreshJob.class))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build()))return true;
            c.getSharedPreferences("bp",0).edit().putString("refresh_status","La vérification n’a pas pu démarrer.").apply();
        }catch(RuntimeException unavailable){record(c,"refresh_status","Impossible de programmer la vérification.");}
        return false;
    }
    @Override public boolean onStartJob(JobParameters p){
        int id=p.getJobId();if(!known(id))return false;executor.cancel(running.remove(id));
        final java.util.concurrent.FutureTask<Void> task=new java.util.concurrent.FutureTask<Void>(()->{
            boolean fail=false;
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
                        try{Rules.refresh(this);outcome="Filtre publicitaire mis à jour.";}catch(Exception e){fail=true;outcome="Impossible de mettre à jour le filtre publicitaire.";}
                        if(!Thread.currentThread().isInterrupted())try{getSharedPreferences("bp",0).edit().putString("filter_status",outcome).apply();}
                        catch(RuntimeException unavailable){fail=true;}
                    }
                    RuleParser.checkInterrupted();
                    if(!Rules.maintainSigned(this,id==MANUAL))fail=true;
                }catch(java.io.InterruptedIOException cancelled){throw cancelled;}
                catch(java.io.IOException|RuntimeException unavailable){fail=true;}
            }
            RuleParser.checkInterrupted();
            if(checksApp(id)){String outcome;
                try{outcome=Updates.check(this,()->{
                    try{
                        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
                        return cm!=null&&cm.getActiveNetwork()!=null&&!cm.isActiveNetworkMetered();
                    }catch(RuntimeException unavailable){return false;}
                });}catch(Exception e){fail=true;outcome="Mise à jour indisponible ou non vérifiée.";}
                if(!Thread.currentThread().isInterrupted())try{getSharedPreferences("bp",0).edit().putString("apk_status",outcome).apply();}
                catch(RuntimeException unavailable){fail=true;}
            }
            RuleParser.checkInterrupted();

            if(fail)throw new java.io.IOException("Actualisation incomplète");
            return null;
        }){
            @Override protected void done(){
                // Completion must refer to this exact execution, not a rescheduled job with the same id.
                main.post(()->{
                    if(running.get(id)!=this)return;
                    running.remove(id);
                    if(isCancelled())return;
                    boolean retry=false;
                    try{get();}catch(InterruptedException interrupted){Thread.currentThread().interrupt();retry=true;}
                    catch(ExecutionException failed){retry=true;}
                    if(id==MANUAL)record(RefreshJob.this,"refresh_status",retry?"Vérification incomplète. Nouvelle tentative prévue.":"Vérification terminée");
                    jobFinished(p,retry);
                });
            }
        };
        if(id==MANUAL)record(this,"refresh_status","Vérification en cours…");
        running.put(id,task);executor.execute(task);return true;
    }
    @Override public boolean onStopJob(JobParameters p){executor.cancel(running.remove(p.getJobId()));if(p.getJobId()==MANUAL)record(this,"refresh_status","Vérification interrompue. Nouvelle tentative prévue.");return true;}
    @Override public void onDestroy(){for(FutureTask<?> f:running.values())executor.cancel(f);running.clear();executor.shutdownNow();super.onDestroy();}
}
