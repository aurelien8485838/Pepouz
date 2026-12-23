package fr.bloquepub.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Build;

final class Notifications {
    private Notifications(){}
    static void channels(Context c){
        NotificationManager n=c.getSystemService(NotificationManager.class);
        n.createNotificationChannel(new NotificationChannel("vpn",c.getString(R.string.notification_channel_vpn),NotificationManager.IMPORTANCE_LOW));
        n.createNotificationChannel(new NotificationChannel("updates",c.getString(R.string.notification_channel_updates),NotificationManager.IMPORTANCE_DEFAULT));
    }
    /** Brings the open window back instead of stacking a second one on it. */
    static Intent open(Context c){return new Intent(c,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP);}
    static PendingIntent main(Context c){return PendingIntent.getActivity(c,0,open(c),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);}
    /** A real one-gesture button, delivered only to this application's private receiver. */
    static Notification.Action action(Context c,String command,int label){
        PendingIntent target=PendingIntent.getBroadcast(c,command.hashCode(),new Intent(c,QuickReceiver.class).setAction(command),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Action.Builder b=new Notification.Action.Builder((Icon)null,c.getString(label),target);
        // Lowering the protection from the lock screen requires unlocking the phone.
        if(Build.VERSION.SDK_INT>=31&&QuickAction.PAUSE.equals(command))b.setAuthenticationRequired(true);
        return b.build();
    }
    private static void cancel(Context c,int id){try{NotificationManager n=c.getSystemService(NotificationManager.class);if(n!=null)n.cancel(id);}catch(RuntimeException ignored){}}
    static void clearUpdate(Context c){cancel(c,2);}
    static void clearProtectionEvent(Context c){cancel(c,3);}
    /** offer: a button may restore the protection at once. Never when another VPN took over: asking Android
     * whether this application is still authorised would itself take the place back. */
    static void protectionEvent(Context c,boolean incident,boolean offer){
        try{
            channels(c);
            Notification.Builder b=new Notification.Builder(c,"vpn")
                .setSmallIcon(incident?R.drawable.ic_pepouze_notify_error:R.drawable.ic_pepouze_notify_stopped)
                .setColor(c.getColor(incident?R.color.visage_error_bg:R.color.visage_paused_bg))
                .setContentTitle(c.getString(incident?R.string.error_title:R.string.protection_inactive))
                .setContentText(c.getString(incident?R.string.notification_incident_message:R.string.notification_stopped_message))
                .setAutoCancel(true).setContentIntent(main(c));
            // Without the Android authorization, only the application can ask for it.
            if(offer&&QuickAction.permitted(c))b.addAction(action(c,QuickAction.RESUME,R.string.enable_protection));
            c.getSystemService(NotificationManager.class).notify(3,b.build());
        }catch(RuntimeException ignored){}
    }
    static void update(Context c){
        try{
            channels(c);
            c.getSystemService(NotificationManager.class).notify(2,new Notification.Builder(c,"updates")
                .setSmallIcon(R.drawable.ic_pepouze_notification).setColor(c.getColor(R.color.visage_active_bg))
                .setContentTitle(c.getString(R.string.brand_update_notification)).setContentText(c.getString(R.string.notification_update_ready))
                .setContentIntent(main(c)).setAutoCancel(true).build());
        }catch(RuntimeException ignored){}
    }
}
