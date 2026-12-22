package fr.bloquepub.app;

import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.widget.Toast;

/** Optional Android quick-settings button. Refreshed only while the panel is open. */
public final class QuickTile extends TileService {
    private final Handler main=new Handler(Looper.getMainLooper());
    private final Runnable refresh=new Runnable(){public void run(){show();main.postDelayed(this,1000);}};
    @Override public void onStartListening(){main.removeCallbacks(refresh);refresh.run();}
    @Override public void onStopListening(){main.removeCallbacks(refresh);}
    @Override public void onDestroy(){main.removeCallbacks(refresh);super.onDestroy();}
    @Override public void onClick(){
        // Lowering the protection needs an unlocked phone; restoring it does not.
        if(QuickAction.running()&&isLocked()){unlockAndRun(this::toggle);return;}
        toggle();
    }
    private void toggle(){
        if(!QuickAction.running()&&!QuickAction.permitted(this)){open();return;}
        int failure=QuickAction.running()?QuickAction.pause(this):QuickAction.resume(this);
        if(failure!=0)Toast.makeText(this,failure,Toast.LENGTH_LONG).show();
        show();
    }
    // The older call is reached only below Android 14, where the replacement does not exist.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @SuppressWarnings("deprecation")
    private void open(){
        if(Build.VERSION.SDK_INT>=34)startActivityAndCollapse(Notifications.main(this));
        else startActivityAndCollapse(new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }
    private void show(){
        Tile tile=getQsTile();if(tile==null)return;
        boolean paused=!QuickAction.running()&&AutoStart.remaining(this)>0;
        int message=DnsVpn.shownMessage();
        int text=paused?R.string.tile_paused:!QuickAction.running()?R.string.tile_off:
                message==R.string.ui_filters_active?R.string.tile_active:
                DnsVpn.warningMessage(message)?R.string.ui_filters_partial:R.string.tcp_starting;
        tile.setState(QuickAction.running()?Tile.STATE_ACTIVE:Tile.STATE_INACTIVE);
        tile.setIcon(Icon.createWithResource(this,paused?R.drawable.ic_pepouze_notify_pause:!QuickAction.running()?R.drawable.ic_pepouze_notify_stopped:DnsVpn.notificationIcon(message)));
        tile.setLabel(getString(R.string.app_name));
        if(Build.VERSION.SDK_INT>=29)tile.setSubtitle(getString(text));
        tile.setContentDescription(getString(R.string.app_name)+", "+getString(text));
        tile.updateTile();
    }
}
