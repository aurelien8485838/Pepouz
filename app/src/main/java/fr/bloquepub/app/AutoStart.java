package fr.bloquepub.app;

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;

/** Persisted user intent, independent of observed tunnel health. */
final class AutoStart {
    private static final String FILE="vpn_boot", KEY="resume", PAUSE="pause_until";
    static final long PAUSE_MS=300_000L;
    private static final String PAUSE_DURATION="pause_duration";
    private static final long MORNING_MIN=2*3_600_000L, MORNING_MAX=28*3_600_000L;
    /** Four presets, or a pause until the next 8 a.m.; nothing longer can be stored. */
    static boolean validDuration(long ms){return ms==PAUSE_MS||ms==900_000L||ms==1_800_000L||ms==3_600_000L||ms>=MORNING_MIN&&ms<=MORNING_MAX;}
    private static Boolean inProcess,pendingPause;
    private static long elapsedDeadline=-1,pauseLength;
    private AutoStart() {}
    static synchronized boolean requested(Context context) {
        try { return inProcess!=null?inProcess:context.getSharedPreferences(FILE,0).getBoolean(KEY,false); }
        catch(RuntimeException unavailable){return false;}
    }
    static synchronized boolean remember(Context context, boolean enabled) {
        return save(context,enabled,0, -1);
    }
    static synchronized boolean pause(Context context) {
        return pauseAt(context,System.currentTimeMillis(),SystemClock.elapsedRealtime());
    }
    static synchronized boolean pauseAt(Context context,long wall,long elapsed){
        return pauseAt(context,wall,elapsed,PAUSE_MS);
    }
    static synchronized boolean pause(Context context,int minutes){
        return pauseAt(context,System.currentTimeMillis(),SystemClock.elapsedRealtime(),minutes*60_000L);
    }
    static synchronized boolean pauseUntilMorning(Context context){
        return pauseAt(context,System.currentTimeMillis(),SystemClock.elapsedRealtime(),PauseText.untilMorning(java.time.ZonedDateTime.now()));
    }
    static synchronized boolean pauseAt(Context context,long wall,long elapsed,long duration){
        if(!validDuration(duration)||!requested(context)||wall<=0||elapsed<0||wall>Long.MAX_VALUE-duration||elapsed>Long.MAX_VALUE-duration)return false;
        if(save(context,true,wall+duration,elapsed+duration,duration))return true;
        // A failed pause is not a request to disable an already authorized VPN.
        inProcess=true;pendingPause=false;elapsedDeadline=0;
        try{context.getSharedPreferences(FILE,0).edit().putBoolean(KEY,true).putString(PAUSE,"0").commit();}
        catch(RuntimeException unavailable){/* keep confirmed activation in this process */}
        return false;
    }
    private static boolean save(Context context,boolean enabled,long wallDeadline,long monotonicDeadline){
        return save(context,enabled,wallDeadline,monotonicDeadline,PAUSE_MS);
    }
    private static boolean save(Context context,boolean enabled,long wallDeadline,long monotonicDeadline,long duration){
        inProcess=false;pendingPause=false;elapsedDeadline=-1;
        try {
            if(!context.getSharedPreferences(FILE,0).edit().putBoolean(KEY,enabled)
                    .putLong(PAUSE_DURATION,duration).putString(PAUSE,Long.toString(wallDeadline)).commit())return false;
            inProcess=enabled;pendingPause=enabled&&wallDeadline>0;elapsedDeadline=monotonicDeadline;pauseLength=duration;
            return true;
        }catch(RuntimeException unavailable){return false;}
    }
    /** Monotonic within a process; after process death bound the persisted wall-clock remainder. */
    static synchronized long remaining(Context context){
        return remainingAt(context,System.currentTimeMillis(),SystemClock.elapsedRealtime());
    }
    static synchronized long remainingAt(Context context,long current,long now){
        if(!requested(context))return 0;
        if(elapsedDeadline<0){
            try {
                long wall=Long.parseLong(context.getSharedPreferences(FILE,0).getString(PAUSE,"0"));
                pendingPause=wall>0;
                long duration=context.getSharedPreferences(FILE,0).getLong(PAUSE_DURATION,PAUSE_MS);
                if(!validDuration(duration))duration=PAUSE_MS;
                long left=wall>current&&current>=0?Math.min(duration,wall-current):0;
                elapsedDeadline=now+left;pauseLength=duration;
            }catch(RuntimeException invalid){pendingPause=false;elapsedDeadline=now;return 0;}
        }
        return Math.max(0,elapsedDeadline-now);
    }
    /** Share of the running pause that is still ahead, from 1 to 0. For display only. */
    static synchronized float share(Context context){
        long left=remaining(context);
        return left<=0||pauseLength<=0?0f:Math.min(1f,left/(float)pauseLength);
    }
    static synchronized boolean hasPause(Context context){
        if(!requested(context))return false;
        if(pendingPause!=null)return pendingPause;
        try{return pendingPause=Long.parseLong(context.getSharedPreferences(FILE,0).getString(PAUSE,"0"))>0;}
        catch(RuntimeException invalid){return false;}
    }
    /** Expired pause cleanup must not undo the existing confirmed activation on disk failure.
     * Also used when Android requires lockdown; caller warns of that exception. */
    static synchronized boolean finishPause(Context context){
        if(!requested(context))return false;
        inProcess=true;pendingPause=false;elapsedDeadline=0;
        try{return context.getSharedPreferences(FILE,0).edit().putString(PAUSE,"0").commit();}
        catch(RuntimeException unavailable){return false;}
    }
    /** Another application's VPN is connected. Read-only, unlike VpnService.prepare(), which would replace it. */
    static boolean otherVpn(Context context){
        try{
            ConnectivityManager networks=context.getSystemService(ConnectivityManager.class);
            if(networks==null)return false;
            for(Network network:networks.getAllNetworks()){
                NetworkCapabilities caps=networks.getNetworkCapabilities(network);
                // A tunnel of this application that Android has not finished removing is not another VPN.
                if(caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        &&!(Build.VERSION.SDK_INT>=30&&caps.getOwnerUid()==Process.myUid()))return true;
            }
        }catch(RuntimeException unavailable){/* the usual authorisation check still applies */}
        return false;
    }
    /** Restores a protection the user left on, after Android ended the process. Never asks, never replaces another VPN. */
    static boolean restore(Context context){
        if(!DnsVpn.idle()||!requested(context)||otherVpn(context)||!canResume(context))return false;
        try{return context.startForegroundService(new Intent(context,DnsVpn.class).setAction(DnsVpn.BOOT_RESUME))!=null;}
        catch(RuntimeException refused){return false;}
    }
    static boolean canResume(Context context) {
        try { return requested(context) && VpnService.prepare(context)==null; }
        catch (RuntimeException unavailable) { return false; }
    }
}
