package fr.bloquepub.app;

import android.content.*;
import android.net.*;
import android.os.Build;
import java.util.*;

/** Exercises real receiver and persisted-choice adapter against host doubles. */
public final class BootReceiverTest {
    private static int assertions;
    private static void ok(boolean v){assertions++;if(!v)throw new AssertionError("boot assertion "+assertions);}
    private static final class Preferences implements SharedPreferences {
        final Map<String,Object> map=new HashMap<>();
        boolean fail, throwWrite;
        public String getString(String k,String d){return (String)map.getOrDefault(k,d);}
        public boolean getBoolean(String k,boolean d){return (Boolean)map.getOrDefault(k,d);}
        public long getLong(String k,long d){return (Long)map.getOrDefault(k,d);}
        public Editor edit(){return new Editor(){
            final Map<String,Object> updates=new HashMap<>();
            public Editor putString(String k,String v){updates.put(k,v);return this;}
            public Editor putBoolean(String k,boolean v){updates.put(k,v);return this;}
            public Editor putLong(String k,long v){updates.put(k,v);return this;}
            public Editor remove(String k){updates.put(k,null);return this;}
            public boolean commit(){if(throwWrite)throw new IllegalStateException();if(fail)return false;map.putAll(updates);return true;}
            public void apply(){commit();}
        };}
    }
    private static final class Device extends Context {
        final Preferences boot=new Preferences(), general=new Preferences();
        int starts; Intent last; boolean failStart, nullStart;
        final ConnectivityManager networks=new ConnectivityManager();
        public <T> T getSystemService(Class<T> service){return service.cast(networks);}
        public SharedPreferences getSharedPreferences(String name,int mode){return name.equals("vpn_boot")?boot:general;}
        public ComponentName startForegroundService(Intent intent){starts++;last=intent;if(failStart)throw new IllegalStateException();return nullStart?null:new ComponentName();}
    }
    private static void processRestart() throws Exception {
        java.lang.reflect.Field choice=AutoStart.class.getDeclaredField("inProcess");choice.setAccessible(true);choice.set(null,null);
        java.lang.reflect.Field pending=AutoStart.class.getDeclaredField("pendingPause");pending.setAccessible(true);pending.set(null,null);
        java.lang.reflect.Field deadline=AutoStart.class.getDeclaredField("elapsedDeadline");deadline.setAccessible(true);deadline.setLong(null,-1);
    }
    public static void main(String[] args) throws Exception {
        Device d=new Device(); BootReceiver r=new BootReceiver(); Intent boot=new Intent(Intent.ACTION_BOOT_COMPLETED);
        VpnService.authorized=true;
        // Unrelated broadcasts do nothing.
        r.onReceive(d,null);r.onReceive(d,new Intent("other"));ok(RefreshJob.calls==0);ok(d.starts==0);
        // A newly installed app never requests permission or starts a VPN in the background.
        r.onReceive(d,boot);ok(RefreshJob.calls==1);ok(d.starts==0);ok(VpnService.checks==0);
        // Explicit activation persists consent to resume (separate from Android VPN authorization).
        ok(AutoStart.remember(d,true));ok(d.boot.getBoolean("resume",false));
        VpnService.authorized=false;r.onReceive(d,boot);ok(d.starts==0);ok(VpnService.checks==1);
        VpnService.authorized=true;r.onReceive(d,boot);ok(d.starts==1);ok(d.last.component==DnsVpn.class);ok(DnsVpn.BOOT_RESUME.equals(d.last.getAction()));
        // Scheduler failure must not block a permitted VPN.
        RefreshJob.fail=true;r.onReceive(d,boot);ok(d.starts==2);RefreshJob.fail=false;
        // System refusal is reported; no permission dialog or retry loop is launched.
        d.failStart=true;r.onReceive(d,boot);ok(d.starts==3);ok(!d.general.getString("vpn_error","").isEmpty());d.failStart=false;
        d.general.map.clear();d.nullStart=true;r.onReceive(d,boot);ok(d.starts==4);ok(!d.general.getString("vpn_error","").isEmpty());d.nullStart=false;
        VpnService.fail=true;r.onReceive(d,boot);ok(d.starts==4);VpnService.fail=false;
        // Pause (also checked by the service at delivery) wins over a queued boot resume.
        ok(AutoStart.remember(d,false));ok(!d.boot.getBoolean("resume",true));ok(!AutoStart.canResume(d));
        r.onReceive(d,boot);ok(d.starts==4);
        // Simulate a disk refusal; do not let an old stored true authorize a queued start in this process.
        ok(AutoStart.remember(d,true));d.boot.fail=true;ok(!AutoStart.remember(d,false));ok(d.boot.getBoolean("resume",false));ok(!AutoStart.canResume(d));
        r.onReceive(d,boot);ok(d.starts==4);
        d.boot.fail=false;d.boot.throwWrite=true;ok(!AutoStart.remember(d,true));ok(!AutoStart.canResume(d));
        d.boot.throwWrite=false;ok(AutoStart.remember(d,true));r.onReceive(d,boot);ok(d.starts==5);
        // Pause retains prior authorization but must not be interpreted as a live tunnel.
        long wall=1_000_000,elapsed=10_000;
        ok(AutoStart.pauseAt(d,wall,elapsed));ok(AutoStart.hasPause(d));ok(AutoStart.requested(d));
        ok(AutoStart.remainingAt(d,wall,elapsed)==300_000);
        ok(AutoStart.remainingAt(d,wall+900_000,elapsed+1_000)==299_000); // wall jump forward
        ok(AutoStart.remainingAt(d,wall-900_000,elapsed+299_999)==1); // wall jump backward
        ok(AutoStart.remainingAt(d,wall,elapsed+300_000)==0);
        ok(AutoStart.remainingAt(d,wall,elapsed+600_000)==0);
        // Simulate process recreation and boot; the remaining pause is restored, not restarted.
        processRestart();ok(AutoStart.requested(d));ok(AutoStart.hasPause(d));
        ok(AutoStart.remainingAt(d,wall+120_000,100)==180_000);
        ok(AutoStart.remainingAt(d,wall+120_000,180_100)==0);
        processRestart();ok(AutoStart.remainingAt(d,wall+400_000,50)==0);
        processRestart();ok(AutoStart.remainingAt(d,wall-400_000,50)==300_000); // bound clock rollback
        VpnService.authorized=false;ok(!AutoStart.canResume(d));int starts=d.starts;r.onReceive(d,boot);ok(d.starts==starts);
        VpnService.authorized=true;r.onReceive(d,boot);ok(d.starts==starts+1); // service handles remaining delay
        ok(AutoStart.remember(d,true));ok(!AutoStart.hasPause(d));ok(AutoStart.remainingAt(d,wall,elapsed)==0);
        ok(AutoStart.pauseAt(d,wall,elapsed));ok(AutoStart.remember(d,false));ok(!AutoStart.hasPause(d));
        ok(!AutoStart.canResume(d));ok(AutoStart.remainingAt(d,wall,elapsed)==0);ok(!AutoStart.pauseAt(d,wall,elapsed));
        processRestart();ok(!AutoStart.canResume(d));
        ok(AutoStart.remember(d,true));d.boot.fail=true;ok(!AutoStart.pauseAt(d,wall,elapsed));ok(AutoStart.canResume(d));ok(!AutoStart.hasPause(d));
        d.boot.fail=false;ok(AutoStart.remember(d,true));d.boot.map.put("pause_until","corrupt");processRestart();
        ok(!AutoStart.hasPause(d));ok(AutoStart.remainingAt(d,wall,elapsed)==0);
        // Alarm wakeups do not refresh lists or bypass an explicit stop/authorization.
        Intent wake=new Intent(BootReceiver.PAUSE_WAKEUP);int refreshes=RefreshJob.calls;
        starts=d.starts;r.onReceive(d,wake);ok(d.starts==starts);ok(RefreshJob.calls==refreshes);
        ok(AutoStart.pauseAt(d,wall,elapsed));r.onReceive(d,wake);ok(d.starts==starts+1);ok(RefreshJob.calls==refreshes);
        VpnService.authorized=false;r.onReceive(d,wake);ok(d.starts==starts+1);VpnService.authorized=true;
        d.failStart=true;d.general.map.clear();r.onReceive(d,wake);ok(d.starts==starts+2);ok(d.general.getString("vpn_error","").contains("Reprise"));d.failStart=false;
        // Expiration cleanup is not a new activation choice: a failed cleanup does not
        // lose confirmed consent or leave the active process stuck in a pause.
        d.boot.fail=true;ok(!AutoStart.finishPause(d));ok(AutoStart.canResume(d));ok(!AutoStart.hasPause(d));ok(AutoStart.remainingAt(d,wall,elapsed)==0);
        r.onReceive(d,wake);ok(d.starts==starts+2);d.boot.fail=false;
        ok(AutoStart.pauseAt(d,wall,elapsed));ok(AutoStart.finishPause(d));ok(!AutoStart.hasPause(d));
        processRestart();ok(AutoStart.canResume(d));ok(!AutoStart.hasPause(d));
        ok(AutoStart.pauseAt(d,wall,elapsed));ok(AutoStart.remember(d,false));r.onReceive(d,wake);ok(d.starts==starts+2);
        ok(AutoStart.remember(d,true));
        // Existing boolean-only preferences migrate without forcing a pause.
        d.boot.map.remove("pause_until");processRestart();ok(AutoStart.requested(d));ok(AutoStart.remainingAt(d,wall,elapsed)==0);
        for(long duration:new long[]{300_000,900_000,1_800_000,3_600_000}){
            ok(AutoStart.pauseAt(d,wall,elapsed,duration));
            ok(AutoStart.remainingAt(d,wall,elapsed)==duration);
            processRestart();ok(AutoStart.remainingAt(d,wall+60_000,100)==duration-60_000);
            processRestart();ok(AutoStart.remainingAt(d,wall-60_000,100)==duration);
            ok(AutoStart.finishPause(d));
        }
        ok(!AutoStart.pauseAt(d,wall,elapsed,0));
        ok(!AutoStart.pauseAt(d,wall,elapsed,3_600_001));
        ok(!AutoStart.hasPause(d));
        // An update of the application ends the VPN process: the confirmed choice is restored, never invented.
        Intent updated=new Intent(Intent.ACTION_MY_PACKAGE_REPLACED);
        ok(AutoStart.remember(d,true));starts=d.starts;refreshes=RefreshJob.calls;int cleaned=Updates.calls;
        r.onReceive(d,updated);ok(d.starts==starts+1);ok(RefreshJob.calls==refreshes+1);ok(Updates.calls==cleaned+1);
        ok(DnsVpn.BOOT_RESUME.equals(d.last.getAction()));
        ok(AutoStart.remember(d,false));r.onReceive(d,updated);ok(d.starts==starts+1);
        ok(AutoStart.remember(d,true));
        // Another VPN is in use. prepare() would silently replace it, so it must not even be called.
        Network other=new Network(),wifi=new Network();
        d.networks.networks.put(wifi,new NetworkCapabilities(NetworkCapabilities.TRANSPORT_WIFI,-1));ok(!AutoStart.otherVpn(d));
        d.networks.networks.put(other,new NetworkCapabilities(NetworkCapabilities.TRANSPORT_VPN,-1));ok(AutoStart.otherVpn(d));
        starts=d.starts;int checks=VpnService.checks;
        r.onReceive(d,boot);r.onReceive(d,updated);ok(!AutoStart.restore(d));ok(d.starts==starts);ok(VpnService.checks==checks);
        // At the end of a pause the service is still told, to say so and stop; it is the one that must not take over.
        ok(AutoStart.pauseAt(d,wall,elapsed));r.onReceive(d,wake);ok(d.starts==starts+1);ok(VpnService.checks==checks);ok(AutoStart.finishPause(d));
        // Its own tunnel, not yet removed by Android, is not another VPN; older Android cannot tell and waits.
        d.networks.networks.put(other,new NetworkCapabilities(NetworkCapabilities.TRANSPORT_VPN,10123));ok(!AutoStart.otherVpn(d));
        Build.VERSION.SDK_INT=29;ok(AutoStart.otherVpn(d));Build.VERSION.SDK_INT=34;
        // A network query refused by the phone falls back to the ordinary authorisation check.
        d.networks.fail=true;ok(!AutoStart.otherVpn(d));d.networks.fail=false;d.networks.networks.clear();
        // Restoration: only an idle service, a confirmed choice and an existing authorisation.
        starts=d.starts;ok(AutoStart.restore(d));ok(d.starts==starts+1);
        DnsVpn.idle=false;ok(!AutoStart.restore(d));DnsVpn.idle=true;
        VpnService.authorized=false;ok(!AutoStart.restore(d));VpnService.authorized=true;
        ok(AutoStart.remember(d,false));ok(!AutoStart.restore(d));ok(d.starts==starts+1);
        ok(AutoStart.remember(d,true));d.failStart=true;ok(!AutoStart.restore(d));d.failStart=false;d.nullStart=true;ok(!AutoStart.restore(d));d.nullStart=false;
        System.out.println("BootReceiver: "+assertions+" assertions OK (host Android doubles)");
    }
}
