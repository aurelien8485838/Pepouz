package fr.bloquepub.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Normal boot/unlock, update of this application, or private best-effort pause wakeup. Never requests VPN permission. */
public final class BootReceiver extends BroadcastReceiver {
    static final String PAUSE_WAKEUP="fr.bloquepub.PAUSE_WAKEUP";
    @Override public void onReceive(Context context, Intent intent) {
        if(intent==null)return;
        boolean boot=Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction());
        boolean wake=PAUSE_WAKEUP.equals(intent.getAction());
        // Android stops the VPN while it installs an update: without this, the protection stayed off.
        boolean updated=Intent.ACTION_MY_PACKAGE_REPLACED.equals(intent.getAction());
        if(!boot&&!wake&&!updated)return;
        // Independent best-effort maintenance; a scheduler failure must not block a permitted VPN.
        if(updated)Updates.cleanupAsync(context);
        if(!wake)try { RefreshJob.schedule(context); } catch(RuntimeException unavailable) { /* retry on next app open */ }
        try {
            if(wake&&!AutoStart.hasPause(context))return;
            if(AutoStart.requested(context)&&AutoStart.otherVpn(context)){
                // At the end of a pause the service itself says that another VPN is in use.
                if(!wake)return;
            }else if(!AutoStart.canResume(context))return;
            if(context.startForegroundService(new Intent(context,DnsVpn.class).setAction(DnsVpn.BOOT_RESUME))==null)
                throw new IllegalStateException("VPN service unavailable");
        } catch(RuntimeException unavailable) {
            try { context.getSharedPreferences("bp",0).edit().putString("vpn_error",!wake?"Démarrage automatique indisponible":"Reprise automatique indisponible").apply(); }
            catch(RuntimeException storageUnavailable) { /* cannot record; no false active state */ }
        }
    }
}
