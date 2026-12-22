package fr.bloquepub.app;

import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/** One-gesture commands shared by the notification and the quick-settings tile. Never asks for a permission. */
final class QuickAction {
    static final String PAUSE="fr.bloquepub.QUICK_PAUSE",RESUME="fr.bloquepub.QUICK_RESUME";
    static final int PAUSE_MINUTES=15;
    private QuickAction(){}
    static boolean running(){return DnsVpn.active||DnsVpn.recovering;}
    /** Returns 0 on success, otherwise the message to show. A refused pause never stops the protection. */
    static int pause(Context c){
        if(!running())return 0;
        if(DnsVpn.lockdownNow())return R.string.ui_pause_lockdown;
        if(!AutoStart.pause(c,PAUSE_MINUTES))return R.string.ui_boot_choice_failed;
        if(deliver(c))return 0;
        AutoStart.finishPause(c);
        return R.string.ui_vpn_start_failed;
    }
    static boolean permitted(Context c){
        try{return VpnService.prepare(c)==null;}catch(RuntimeException unavailable){return false;}
    }
    static int resume(Context c){
        if(running())return 0;
        if(!permitted(c))return R.string.ui_vpn_start_failed;
        if(!AutoStart.remember(c,true))return R.string.ui_boot_choice_failed;
        if(!deliver(c))return R.string.ui_vpn_start_failed;
        Notifications.clearProtectionEvent(c);
        return 0;
    }
    private static boolean deliver(Context c){
        try{return c.startForegroundService(new Intent(c,DnsVpn.class).setAction(DnsVpn.USER_CHOICE))!=null;}
        catch(RuntimeException unavailable){return false;}
    }
}
