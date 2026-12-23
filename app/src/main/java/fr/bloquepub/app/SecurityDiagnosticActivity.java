package fr.bloquepub.app;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.List;

/** Shared, user-triggered observations; not an independently launchable component. */
abstract class SecurityDiagnosticActivity extends Activity {
    private boolean securityResumed;
    private long permissionsRequest;
    private static final java.util.concurrent.atomic.AtomicBoolean PERMISSIONS_SCAN=new java.util.concurrent.atomic.AtomicBoolean();
    private Thread permissionsWorker;
    /** One launcher application. Held in memory by the visible page only, never stored or sent. */
    static final class AppRow {
        final String label,pkg,detail;final int group;
        AppRow(String label,String pkg,String detail,int group){this.label=label;this.pkg=pkg;this.detail=detail;this.group=group;}
    }
    static final class Check {
        final int title;final DeviceSecurityCheck.Finding finding;final String setting;
        Check(int title,DeviceSecurityCheck.Finding finding,String setting){this.title=title;this.finding=finding;this.setting=setting;}
    }
    protected void onAppPermissions(List<AppRow> rows,boolean partial){}
    protected final void visiblePermissions(){
        if(!securityResumed||isFinishing()||isDestroyed())return;
        final long request=++permissionsRequest;
        // The previous reading, cancelled when its page closed, may need a moment to end: try again, never wait forever.
        if(!PERMISSIONS_SCAN.compareAndSet(false,true)){
            getWindow().getDecorView().postDelayed(()->{if(request==permissionsRequest)visiblePermissions();},300);return;
        }
        Context app=getApplicationContext();
        try{permissionsWorker=new Thread(()->{
          try{
            if(Thread.currentThread().isInterrupted())return;
            java.util.Map<String,AppRow> rows=new java.util.HashMap<>();
            boolean partial=false;
            try{
                PackageManager pm=app.getPackageManager();
                Intent launcher=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
                for(android.content.pm.ResolveInfo a:pm.queryIntentActivities(launcher,0)){
                    if(Thread.currentThread().isInterrupted())return;
                    if(a.activityInfo==null||a.activityInfo.packageName==null){partial=true;continue;}
                    String pkg=a.activityInfo.packageName;
                    if(rows.containsKey(pkg))continue;
                    if(rows.size()>=500){partial=true;break;}
                    AppPermissionCheck.Observation observation;
                    String special="";
                    try{
                        android.content.pm.PackageInfo info=pm.getPackageInfo(pkg,PackageManager.GET_PERMISSIONS);
                        observation=AppPermissionCheck.inspect(info.requestedPermissions,info.requestedPermissionsFlags,
                                android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED);
                        special=AppPermissionCheck.specialNames(info.requestedPermissions);
                    }catch(PackageManager.NameNotFoundException|RuntimeException e){observation=AppPermissionCheck.unknown();}
                    String label=pkg;
                    try{label=AppPermissionCheck.safeLabel(a.loadLabel(pm),pkg);}
                    catch(RuntimeException ignored){}
                    String names=observation.grantedNames;
                    if(!special.isEmpty())names+=(names.isEmpty()?"":", ")+special;
                    rows.put(pkg,new AppRow(label,pkg,names,AppPermissionCheck.reviewGroup(observation,special)));
                }
            }catch(RuntimeException e){partial=true;}
            if(Thread.currentThread().isInterrupted())return;
            List<AppRow> ordered=new ArrayList<>(rows.values());
            ordered.sort(java.util.Comparator.comparingInt((AppRow row)->row.group)
                    .thenComparing(row->row.label,String.CASE_INSENSITIVE_ORDER).thenComparing(row->row.pkg));
            final boolean incomplete=partial;
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed()||!securityResumed||request!=permissionsRequest)return;
                onAppPermissions(ordered,incomplete);
            });
          }catch(RuntimeException e){runOnUiThread(()->{
              if(securityResumed&&!isFinishing()&&!isDestroyed()&&request==permissionsRequest)
                  Toast.makeText(this,R.string.ui_security_scan_failed,Toast.LENGTH_LONG).show();
          });}finally{PERMISSIONS_SCAN.set(false);}
        },"bp-visible-permissions");permissionsWorker.start();}catch(RuntimeException e){
            permissionsWorker=null;PERMISSIONS_SCAN.set(false);
            Toast.makeText(this,R.string.ui_security_scan_failed,Toast.LENGTH_LONG).show();
        }
    }
    /** Fresh local observations for the visible page; no storage or network access. */
    protected final List<Check> deviceSecurity(){
        Boolean secure=DeviceSecurityCheck.observe(()->{
            KeyguardManager manager=getSystemService(KeyguardManager.class);
            return manager==null?null:manager.isDeviceSecure();
        });
        Integer encryption=DeviceSecurityCheck.observe(()->{
            android.app.admin.DevicePolicyManager manager=getSystemService(android.app.admin.DevicePolicyManager.class);
            return manager==null?null:manager.getStorageEncryptionStatus();
        });
        Boolean admins=DeviceSecurityCheck.observe(()->{
            android.app.admin.DevicePolicyManager manager=getSystemService(android.app.admin.DevicePolicyManager.class);
            if(manager==null)return null;
            List<android.content.ComponentName> active=manager.getActiveAdmins();
            return active!=null&&!active.isEmpty();
        });
        Integer accessibilityCount=DeviceSecurityCheck.observe(()->{
            android.view.accessibility.AccessibilityManager manager=getSystemService(android.view.accessibility.AccessibilityManager.class);
            if(manager==null)return null;
            List<android.accessibilityservice.AccessibilityServiceInfo> active=
                    manager.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            return active==null?null:active.size();
        });
        Integer usbDebugging=DeviceSecurityCheck.observe(()->Settings.Global.getInt(getContentResolver(),Settings.Global.ADB_ENABLED,-1));
        List<Check> checks=new ArrayList<>();
        checks.add(new Check(R.string.check_lock,DeviceSecurityCheck.lock(secure),Settings.ACTION_SECURITY_SETTINGS));
        checks.add(new Check(R.string.check_updates,DeviceSecurityCheck.patch(Build.VERSION.SECURITY_PATCH,DeviceSecurityCheck.observe(java.time.LocalDate::now)),"android.settings.SYSTEM_UPDATE_SETTINGS"));
        checks.add(new Check(R.string.check_encryption,DeviceSecurityCheck.encryption(encryption),Settings.ACTION_SECURITY_SETTINGS));
        checks.add(new Check(R.string.check_admins,DeviceSecurityCheck.administrators(admins),Settings.ACTION_SECURITY_SETTINGS));
        checks.add(new Check(R.string.check_accessibility,DeviceSecurityCheck.accessibility(accessibilityCount),Settings.ACTION_ACCESSIBILITY_SETTINGS));
        checks.add(new Check(R.string.check_usb,DeviceSecurityCheck.usbDebugging(usbDebugging),Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
        return checks;
    }
    /** Opens one Android settings page, or the settings home when the phone does not offer it. */
    protected final void openSetting(Intent wanted){
        if(!securityResumed||isFinishing()||isDestroyed())return;
        try{startActivity(wanted);return;}catch(RuntimeException unavailable){/* general settings below */}
        try{startActivity(new Intent(Settings.ACTION_SETTINGS));}
        catch(RuntimeException e){Toast.makeText(this,R.string.ui_security_settings_unavailable,Toast.LENGTH_LONG).show();}
    }
    /** Discard stale deliveries when a host leaves its current navigation space. */
    protected final void invalidateSecurityDelivery(){permissionsRequest++;if(permissionsWorker!=null){permissionsWorker.interrupt();permissionsWorker=null;}}
    @Override protected void onResume(){super.onResume();securityResumed=true;}
    @Override protected void onPause(){securityResumed=false;invalidateSecurityDelivery();super.onPause();}
}
