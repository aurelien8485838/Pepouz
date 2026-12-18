package fr.bloquepub.app;
import android.app.*;
import android.content.*;
final class Notifications {
    static void channels(Context c){NotificationManager n=c.getSystemService(NotificationManager.class);n.createNotificationChannel(new NotificationChannel("vpn",c.getString(R.string.notification_channel_vpn),NotificationManager.IMPORTANCE_LOW));n.createNotificationChannel(new NotificationChannel("updates",c.getString(R.string.notification_channel_updates),NotificationManager.IMPORTANCE_DEFAULT));}
    static PendingIntent main(Context c){return PendingIntent.getActivity(c,0,new Intent(c,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);}
    static void clearUpdate(Context c){try{NotificationManager n=c.getSystemService(NotificationManager.class);if(n!=null)n.cancel(2);}catch(RuntimeException ignored){}}
    static void clearProtectionEvent(Context c){try{NotificationManager n=c.getSystemService(NotificationManager.class);if(n!=null)n.cancel(3);}catch(RuntimeException ignored){}}
    static void protectionEvent(Context c,boolean incident){
        try{
            channels(c);
            c.getSystemService(NotificationManager.class).notify(3,new Notification.Builder(c,"vpn")
                .setSmallIcon(incident?R.drawable.ic_pepouze_notify_error:R.drawable.ic_pepouze_notify_stopped)
                .setContentTitle(c.getString(incident?R.string.error_title:R.string.protection_inactive))
                .setContentText(c.getString(incident?R.string.notification_incident_message:R.string.notification_stopped_message))
                .setAutoCancel(true).setContentIntent(main(c)).build());
        }catch(RuntimeException ignored){}
    }
    static void update(Context c){try{channels(c);c.getSystemService(NotificationManager.class).notify(2,new Notification.Builder(c,"updates").setSmallIcon(R.drawable.ic_pepouze_notification).setContentTitle(c.getString(R.string.brand_update_notification)).setContentText(c.getString(R.string.notification_update_ready)).setStyle(new Notification.BigTextStyle().bigText(c.getString(R.string.notification_update_ready))).setContentIntent(main(c)).setAutoCancel(true).build());}catch(RuntimeException ignored){}}
}
