package fr.bloquepub.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.widget.Toast;

/** Private target of the notification buttons. Not exported: no other application can reach it. */
public final class QuickReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context,Intent intent){
        String action=intent==null?null:intent.getAction();
        int failure=QuickAction.PAUSE.equals(action)?QuickAction.pause(context):QuickAction.RESUME.equals(action)?QuickAction.resume(context):0;
        if(failure!=0)Toast.makeText(context,failure,Toast.LENGTH_LONG).show();
    }
}
