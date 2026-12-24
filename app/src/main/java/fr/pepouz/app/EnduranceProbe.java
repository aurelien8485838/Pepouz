package fr.pepouz.app;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Debug;
import android.os.SystemClock;
import android.util.AtomicFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.*;

/** User-started, bounded passive campaign. No wake lock, new service, or network I/O. */
final class EnduranceProbe {
    private final Context app;
    private final AtomicFile checkpoint;
    private EnduranceLog log;
    private String previous="", diskStatus="";
    private boolean busy,stop,loaded;
    private ScheduledThreadPoolExecutor executor;
    private ScheduledFuture<?> pending;
    private long started,duration,interval,serial;
    private NetworkDiagnostics tunnel;
    private long tunnelNumber;
    EnduranceProbe(Context app){this.app=app.getApplicationContext();checkpoint=new AtomicFile(new File(app.getFilesDir(),"endurance-report.txt"));}
    synchronized void load(){
        if(loaded||busy)return;loaded=true;busy=true;
        new Thread(()->{
            String result="",error="";
            try(FileInputStream in=checkpoint.openRead();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(out.size()+n>262144)throw new IOException("oversize");out.write(buf,0,n);}result=new String(out.toByteArray(),StandardCharsets.UTF_8);
                if(result.contains("\nÉtat: EN COURS\n"))result="Campagne précédente interrompue (processus arrêté ou application mise à jour); dernier point sauvegardé, cause inconnue.\n"+result;
            }catch(FileNotFoundException ignored){}catch(IOException|RuntimeException e){error="Lecture du rapport local indisponible.";}
            synchronized(this){previous=result;diskStatus=error;busy=false;}
        },"bp-endurance-load").start();
    }
    synchronized boolean start(int minutes){
        if(busy||minutes!=30&&minutes!=120&&minutes!=1440)return false;
        duration=minutes*EnduranceLog.MINUTE;interval=(minutes==30?1:5)*EnduranceLog.MINUTE;
        started=SystemClock.elapsedRealtime();SimpleDateFormat fmt=new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'",Locale.ROOT);fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        log=new EnduranceLog(duration,interval,BuildConfig.VERSION_NAME,fmt.format(new Date()));previous="";diskStatus="";loaded=true;busy=true;stop=false;tunnel=null;tunnelNumber=0;
        executor=new ScheduledThreadPoolExecutor(1,r->new Thread(r,"bp-endurance"));executor.setRemoveOnCancelPolicy(true);long token=++serial;
        pending=executor.schedule(()->sample(token),0,TimeUnit.MILLISECONDS);return true;
    }
    synchronized void stop(){if(!busy||log==null||!log.running()||stop)return;stop=true;if(pending!=null)pending.cancel(false);executor.execute(()->sample(serial));}
    synchronized void clear(){if(busy)return;busy=true;loaded=true;new Thread(()->{String error="";try{checkpoint.delete();ReportIo.requireAbsent(checkpoint.getBaseFile());}catch(IOException|RuntimeException e){error="Effacement local incomplet ; réessayez.";}synchronized(this){if(error.isEmpty()){log=null;previous="";}diskStatus=error;busy=false;}},"bp-endurance-clear").start();}
    synchronized boolean isBusy(){return busy;}
    synchronized boolean hasReport(){return log!=null||!previous.isEmpty();}
    synchronized String status(){return (log==null?(busy?"Opération locale en cours.":previous.isEmpty()?"Aucune campagne enregistrée.":"Rapport précédent disponible."):(log.running()?(stop?"Arrêt demandé.":"Campagne en cours."):"Campagne terminée ou arrêtée.")+" Échantillons : "+log.count())+(diskStatus.isEmpty()?"":" "+diskStatus);}
    synchronized String report(){return (log!=null?log.report():previous.isEmpty()?"ENDURANCE LOCALE v1\nAucune campagne enregistrée.\n":previous)+(diskStatus.isEmpty()?"":"\n"+diskStatus+"\n");}
    private void sample(long token){
        EnduranceLog current;
        synchronized(this){if(token!=serial||!busy||log==null||!log.running())return;current=log;}
        try{if(!current.add(capture()))current.error();}catch(RuntimeException e){current.error();}
        boolean done;
        synchronized(this){
            boolean reached=SystemClock.elapsedRealtime()-started>=duration;
            done=stop||reached||current.count()>=EnduranceLog.MAX_SAMPLES;
            if(done)current.finish(stop?"ARRÊT UTILISATEUR":reached?"TERMINÉE (durée cible atteinte)":"ARRÊT (limite de prélèvements)");
        }
        String error="";FileOutputStream stream=null;
        try{stream=checkpoint.startWrite();stream.write(current.report().getBytes(StandardCharsets.UTF_8));checkpoint.finishWrite(stream);stream=null;}
        catch(IOException|RuntimeException e){if(stream!=null)checkpoint.failWrite(stream);error="Sauvegarde locale indisponible; exportez avant de fermer.";}
        synchronized(this){diskStatus=error;if(done){busy=false;pending=null;executor.shutdownNow();executor=null;tunnel=null;return;}
            if(stop){return;} // stop() already queued the last sample on this executor.
            long delay=EnduranceLog.nextDelay(SystemClock.elapsedRealtime()-started,duration,interval);pending=executor.schedule(()->sample(token),delay,TimeUnit.MILLISECONDS);
        }
    }
    private static long mem(Debug.MemoryInfo m,String key){try{return Long.parseLong(m.getMemoryStat(key));}catch(RuntimeException e){return -1;}}
    private EnduranceLog.Sample capture(){
        long elapsed=SystemClock.elapsedRealtime(),uptime=SystemClock.uptimeMillis(),cpu=android.os.Process.getElapsedCpuTime();
        Debug.MemoryInfo m=new Debug.MemoryInfo();Debug.getMemoryInfo(m);
        Intent b=app.registerReceiver(null,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));int battery=-1;boolean charging=false;
        if(b!=null){int level=b.getIntExtra(BatteryManager.EXTRA_LEVEL,-1),scale=b.getIntExtra(BatteryManager.EXTRA_SCALE,-1);if(level>=0&&scale>0&&level<=scale)battery=(int)(100L*level/scale);charging=b.getIntExtra(BatteryManager.EXTRA_PLUGGED,0)!=0;}
        NetworkDiagnostics d=DnsVpn.diagnostics;if(d!=tunnel){tunnel=d;tunnelNumber++;}
        NetworkDiagnostics.PassiveTotals totals=d.passiveTotals();
        return new EnduranceLog.Sample(elapsed,uptime,cpu,mem(m,"summary.total-pss"),mem(m,"summary.java-heap"),mem(m,"summary.native-heap"),mem(m,"summary.graphics"),mem(m,"summary.system"),mem(m,"summary.total-swap"),battery,charging,DnsVpn.active,DnsVpn.recovering,DnsVpn.tcpHealth.state().name(),tunnelNumber,totals.total,totals.blocked,totals.failed,totals.rejected,totals.lost,totals.invalid,totals.polls());
    }
}
