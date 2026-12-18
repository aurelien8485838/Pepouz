package fr.bloquepub.app;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.*;
import android.provider.Settings;
import android.widget.Toast;

/** Shared, user-triggered diagnostics; not an independently launchable component. */
abstract class SecurityDiagnosticActivity extends Activity {
    @Override protected void attachBaseContext(Context base){
        AppearanceMode mode=AppearancePreferences.read(base);
        if(mode==AppearanceMode.SYSTEM){super.attachBaseContext(base);return;}
        android.content.res.Configuration config=new android.content.res.Configuration();
        config.uiMode=mode.uiMode(base.getResources().getConfiguration().uiMode);
        super.attachBaseContext(base.createConfigurationContext(config));
    }
    private boolean securityResumed;
    private long permissionsRequest;
    private static final AuditCampaign PERMISSIONS_SCAN=new AuditCampaign();
    private Thread permissionsWorker;
    private static final int SECURITY_EXPORT=12;
    private static final ReportIo SECURITY_REPORT_IO=new ReportIo();
    // Deliberately not saved in Bundle: a recreated activity must request a fresh export.
    private String pendingSecurityReport;
    private void visiblePermissions(){
        if(!securityResumed||isFinishing()||isDestroyed())return;
        if(!PERMISSIONS_SCAN.acquire()){Toast.makeText(this,R.string.ui_security_scan_busy,Toast.LENGTH_SHORT).show();return;}
        final long request=++permissionsRequest;
        Context app=getApplicationContext();
        try{permissionsWorker=new Thread(()->{
          try{
            if(Thread.currentThread().isInterrupted())return;
            java.util.Map<String,String> rows=new java.util.TreeMap<>();
            java.util.Map<String,String> labels=new java.util.HashMap<>();
            java.util.Map<String,Integer> groups=new java.util.HashMap<>();
            boolean partial=false;
            AppPermissionCheck.Summary summary=new AppPermissionCheck.Summary();
            try {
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
                        special=AppPermissionCheck.specialDeclarations(info.requestedPermissions);
                    }catch(PackageManager.NameNotFoundException|RuntimeException e){observation=AppPermissionCheck.unknown();}
                    summary.add(observation);
                    rows.put(pkg,observation.detail+special);
                    groups.put(pkg,AppPermissionCheck.reviewGroup(observation,special));
                    String label=pkg;
                    try{label=AppPermissionCheck.safeLabel(a.loadLabel(pm),pkg);}
                    catch(RuntimeException ignored){}
                    labels.put(pkg,label);
                }
            }catch(RuntimeException e){partial=true;}
            if(Thread.currentThread().isInterrupted())return;
            String heading=getString(R.string.ui_security_apps_scope);
            final String aggregate=summary.report(partial);
            String count=rows.isEmpty()?getString(partial?R.string.ui_security_apps_unavailable:R.string.ui_security_apps_empty):
                    getResources().getQuantityString(R.plurals.ui_security_apps_count,rows.size(),rows.size())+" "+getString(R.string.ui_security_apps_select);
            final String message=heading+"\n\n"+(partial?getString(R.string.ui_security_apps_partial)+" ":"")+count;
            String[] packages=rows.keySet().toArray(new String[0]);
            java.util.Arrays.sort(packages,java.util.Comparator
                    .comparingInt((String pkg)->groups.get(pkg))
                    .thenComparing(pkg->labels.get(pkg),String.CASE_INSENSITIVE_ORDER)
                    .thenComparing(pkg->pkg));
            String[] entries=new String[packages.length+1];
            entries[0]=message;
            for(int i=0;i<packages.length;i++){
                String pkg=packages[i];
                int group=groups.get(pkg);
                String status=group==0?"Autorisations à examiner":group==1?"Informations incomplètes":"Aucun accès ciblé accordé";
                entries[i+1]=labels.get(pkg)+"\n"+pkg+"\n"+status+"\n"+rows.get(pkg);
            }
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed()||!securityResumed||request!=permissionsRequest)return;
                new AlertDialog.Builder(this).setTitle(getString(R.string.ui_security_apps_title))
                    .setItems(entries,(dialog,which)->{
                        if(which==0)return;
                        try{startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.fromParts("package",packages[which-1],null)));}
                        catch(RuntimeException e){Toast.makeText(this,getString(R.string.ui_security_settings_unavailable),Toast.LENGTH_SHORT).show();}
                    }).setPositiveButton("Fermer",null).setNeutralButton("Voir le résumé",(dialog,which)->
                        new AlertDialog.Builder(this).setTitle("Résumé des autorisations").setMessage(aggregate)
                            .setPositiveButton("Fermer",null).setNeutralButton("Exporter le rapport",(d,w)->exportSecurityReport(aggregate,"pépouz-permissions.txt")).show()).show();
            });
          }catch(RuntimeException e){runOnUiThread(()->{
              if(securityResumed&&!isFinishing()&&!isDestroyed()&&request==permissionsRequest)
                  Toast.makeText(this,R.string.ui_security_scan_failed,Toast.LENGTH_LONG).show();
          });}finally{PERMISSIONS_SCAN.release();}
        },"bp-visible-permissions");permissionsWorker.start();}catch(RuntimeException e){
            permissionsWorker=null;PERMISSIONS_SCAN.release();
            Toast.makeText(this,R.string.ui_security_scan_failed,Toast.LENGTH_LONG).show();
        }
    }
    private void exportSecurityReport(String report,String filename){
        if(!securityResumed||isFinishing()||isDestroyed())return;
        if(pendingSecurityReport!=null||SECURITY_REPORT_IO.busy()){
            Toast.makeText(this,getString(R.string.ui_security_export_busy),Toast.LENGTH_SHORT).show();return;
        }
        new AlertDialog.Builder(this).setTitle("Exporter le bilan de sécurité")
            .setMessage("Le rapport ne contient aucun identifiant d’application ni d’administrateur. Le service de fichiers choisi peut conserver ou synchroniser ce rapport.")
            .setNegativeButton("Annuler",null).setPositiveButton("Choisir la destination",(dialog,which)->{
                if(!securityResumed||isFinishing()||isDestroyed()||pendingSecurityReport!=null||SECURITY_REPORT_IO.busy())return;
                pendingSecurityReport=report;
                try{startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("text/plain").putExtra(Intent.EXTRA_TITLE,filename),SECURITY_EXPORT);}
                catch(RuntimeException e){pendingSecurityReport=null;Toast.makeText(this,getString(R.string.ui_security_file_unavailable),Toast.LENGTH_LONG).show();}
            }).show();
    }
    private void receiveSecurityExport(int code,Intent data){
        String report=pendingSecurityReport;pendingSecurityReport=null;
        if(code!=RESULT_OK)return;
        if(report==null){Toast.makeText(this,getString(R.string.ui_security_report_lost),Toast.LENGTH_LONG).show();return;}
        Uri destination=data==null?null:data.getData();
        if(destination==null||!"content".equals(destination.getScheme())||destination.getAuthority()==null||destination.getAuthority().isEmpty()){
            Toast.makeText(this,getString(R.string.ui_security_destination_unavailable),Toast.LENGTH_LONG).show();return;
        }
        Context app=getApplicationContext();Handler main=new Handler(Looper.getMainLooper());
        try{
            if(!SECURITY_REPORT_IO.export(report,()->app.getContentResolver().openOutputStream(destination,"wt"),
                    ok->main.post(()->Toast.makeText(app,ok?app.getString(R.string.ui_security_report_saved):app.getString(R.string.ui_security_report_failed),Toast.LENGTH_LONG).show())))
                Toast.makeText(this,getString(R.string.ui_security_export_busy),Toast.LENGTH_SHORT).show();
        }catch(RuntimeException e){Toast.makeText(this,getString(R.string.ui_security_save_failed),Toast.LENGTH_LONG).show();}
    }
    protected final void deviceSecurity(){
        if(!securityResumed||isFinishing()||isDestroyed())return;
        // Called only on explicit user action; no storage or network access.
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
            java.util.List<android.content.ComponentName> active=manager.getActiveAdmins();
            return active!=null&&!active.isEmpty();
        });
        Integer accessibilityCount=DeviceSecurityCheck.observe(()->{
            android.view.accessibility.AccessibilityManager manager=getSystemService(android.view.accessibility.AccessibilityManager.class);
            if(manager==null)return null;
            java.util.List<android.accessibilityservice.AccessibilityServiceInfo> active=
                    manager.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            return active==null?null:active.size();
        });
        Integer usbDebugging=DeviceSecurityCheck.observe(()->Settings.Global.getInt(getContentResolver(),Settings.Global.ADB_ENABLED,-1));
        String report=DeviceSecurityCheck.report(secure,Build.VERSION.SECURITY_PATCH,
                DeviceSecurityCheck.observe(java.time.LocalDate::now),encryption,admins,accessibilityCount,usbDebugging);
        new AlertDialog.Builder(this).setTitle("Bilan de sécurité Android").setMessage(report)
                .setPositiveButton("Fermer",null)
                .setNegativeButton("Applications visibles",(dialog,which)->visiblePermissions())
                .setNeutralButton("Actions",(dialog,which)->new AlertDialog.Builder(this)
                    .setTitle("Actions du bilan de sécurité")
                    .setItems(new String[]{"Exporter le rapport","Paramètres Android"},(d,w)->{
                        if(w==0){new AlertDialog.Builder(this).setTitle("Aperçu du rapport").setMessage(report)
                            .setNegativeButton("Annuler",null).setPositiveButton("Exporter le rapport",(preview,choice)->exportSecurityReport(report,"pépouz-securite-android.txt")).show();return;}
                        securitySettings();
                    }).setNegativeButton("Annuler",null).show()).show();
    }
    private void securitySettings(){
        if(!securityResumed||isFinishing()||isDestroyed())return;
        String[] labels={"Verrouillage et sécurité","Services d’accessibilité","Installation d’applications inconnues",
                "Affichage par-dessus les autres applications","Applications par défaut","Options pour les développeurs"};
        String[] actions={Settings.ACTION_SECURITY_SETTINGS,Settings.ACTION_ACCESSIBILITY_SETTINGS,
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS,Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS};
        new AlertDialog.Builder(this).setTitle("Vérifications dans Android")
                .setItems(labels,(dialog,which)->{
                    if(!securityResumed||isFinishing()||isDestroyed())return;
                    try{startActivity(new Intent(actions[which]));}
                    catch(RuntimeException unavailable){
                        try{startActivity(new Intent(Settings.ACTION_SETTINGS));}
                        catch(RuntimeException e){Toast.makeText(this,"Ouvrez les paramètres Android manuellement.",Toast.LENGTH_LONG).show();}
                    }
                }).setNegativeButton("Annuler",null).show();
    }
    protected final void cyberSelfTest(AuditCampaign slot,java.util.function.BooleanSupplier idle){
        if(!securityResumed||isFinishing()||isDestroyed()||!slot.acquire())return;
        final long request=++permissionsRequest;
        try{new Thread(()->{
            String result;
            try{result=CyberSelfTest.report(CyberSelfTest.run(getCacheDir().toPath()));}
            catch(RuntimeException e){result=null;}
            finally{slot.release();}
            final String delivered=result;
            runOnUiThread(()->{
                if(!securityResumed||isFinishing()||isDestroyed()||request!=permissionsRequest||!idle.getAsBoolean())return;
                if(delivered==null){Toast.makeText(this,R.string.ui_security_test_failed,Toast.LENGTH_LONG).show();return;}
                new AlertDialog.Builder(this).setTitle(getString(R.string.ui_cyber_tests)).setMessage(delivered)
                    .setPositiveButton("Fermer",null).setNeutralButton("Exporter le rapport",(d,w)->exportSecurityReport(delivered,"pépouz-autotests-cyber.txt")).show();
            });
        },"bp-cyber-selftest").start();}catch(RuntimeException e){slot.release();Toast.makeText(this,"Impossible de lancer les tests. Réessayez.",Toast.LENGTH_SHORT).show();}
    }
    /** Discard stale diagnostic dialogs when a host leaves its current navigation space. */
    protected final void invalidateSecurityDelivery(){permissionsRequest++;if(permissionsWorker!=null){permissionsWorker.interrupt();permissionsWorker=null;}}
    @Override protected void onResume(){super.onResume();securityResumed=true;}
    @Override protected void onPause(){securityResumed=false;invalidateSecurityDelivery();super.onPause();}
    @Override protected void onActivityResult(int request,int code,Intent data){
        super.onActivityResult(request,code,data);
        if(request==SECURITY_EXPORT)receiveSecurityExport(code,data);
    }
}
