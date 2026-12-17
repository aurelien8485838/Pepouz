package fr.bloquepub.app;

import android.app.AlertDialog;
import android.content.*;
import android.net.*;
import android.os.*;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.io.*;
import java.text.SimpleDateFormat;
import java.util.*;

/** User-triggered test center. No background collection, no automatic upload. */
public final class TestCenterActivity extends SecurityDiagnosticActivity {
    private static final int EXPORT=41, IMPORT=42;
    private static final AuditCampaign CAMPAIGN=new AuditCampaign();
    private static final ReportIo REPORT_IO=new ReportIo();
    private static final java.util.concurrent.atomic.AtomicBoolean REPORT_PREPARATION=new java.util.concurrent.atomic.AtomicBoolean();
    private static final String[] MANUAL={"Navigation Wi-Fi", "Navigation données mobiles", "UDP IPv4 via application externe", "UDP IPv6 via application externe", "TCP IPv4 via application externe", "TCP IPv6 via application externe", "Exceptions de domaines", "Exclusion d’applications", "Bascule Wi-Fi / mobile", "Mode avion puis reprise", "Veille 30 min", "Redémarrage du téléphone", "Actualisation des filtres", "Comparaison publicités sans / avec VPN", "Endurance 24 h et batterie", "Repli UDP après panne TCP réelle", "Installation / mise à jour avec signature compatible"};
    private static final String[] CHOICES={"Non testé", "Réussi (déclaré)", "Échec (déclaré)", "Non applicable"};
    private final Spinner[] manual=new Spinner[MANUAL.length];
    private TextView result,probeStatus,enduranceStatus,campaignStatus,reportAvailability;
    private ProgressBar campaignProgress;
    private BrandUi.Section detailsSection;
    private String summary;
    private boolean cancelling;
    private EnduranceProbe endurance(){return ((PepouzeApp)getApplication()).enduranceProbe();}
    private MemoryProbe probe(){return ((PepouzeApp)getApplication()).memoryProbe();}
    private Button run,share,save,cancel,copy;
    
    
    private volatile Thread worker;
    private Thread preparationWorker; // UI-owned; cancel preparation, never an accepted export.
    private Thread importWorker; // UI-owned; interruption is cooperative, not a provider timeout.
    private String automatic;
    private byte[] pendingExport;
    private boolean pendingImport;
    private SelfTest.Report completedReport;
    private AuditComparison.Campaign reference,current;
    private String campaignContext="", comparisonText="";
    private TextView comparisonStatus;
    private AlertDialog previewDialog;
    private NetworkDiagnostics startStats;
    private NetworkDiagnostics.Snapshot startSnapshot;
    private long startAt;
    private int startBattery=-1;
    private boolean running, preparingReport, resumed;
    private long reportGeneration;
    private BrandUi.Section memorySection,enduranceSection,manualSection;
    // Retain sensitive draft text only in process memory across configuration changes.
    private static final class Draft {
        final String automatic, notes, summary;
        final byte[] pending;
        final SelfTest.Report completed;
        AuditComparison.Campaign reference,current;
        String comparisonText;
        boolean pendingImport;
        final NetworkDiagnostics stats;
        final NetworkDiagnostics.Snapshot snapshot;
        final long at;
        final int battery;
        Draft(String automatic,byte[] pending,SelfTest.Report completed,String notes,String summary,NetworkDiagnostics stats,NetworkDiagnostics.Snapshot snapshot,long at,int battery){this.automatic=automatic;this.pending=pending;this.completed=completed;this.notes=notes;this.summary=summary;this.stats=stats;this.snapshot=snapshot;this.at=at;this.battery=battery;}
    }
    // Keep the full diagnostic in the existing export model, not in a giant
    // selectable TextView. The main screen displays only the campaign summary.
    private void renderCampaignSummary(){
        result.setText(completedReport!=null
                ?"Rapport complet disponible avec le bouton Exporter le rapport."
                :summary);
    }
    private String completedOrInterrupted(){return running?getString(R.string.ui_audit_interrupted)+"\n":automatic;}
    @Override public Object onRetainNonConfigurationInstance(){Draft draft=new Draft(completedOrInterrupted(),pendingExport,running?null:completedReport,"",running?getString(R.string.ui_audit_interrupted):summary,startStats,startSnapshot,startAt,startBattery);draft.pendingImport=pendingImport;draft.reference=reference;draft.current=running?null:current;draft.comparisonText=running?"":comparisonText;return draft;}
    private int dp(int n){return BrandUi.dp(this,n);}
    private TextView text(LinearLayout parent,String value,int size){TextView t=BrandUi.text(this,value,size,android.view.Gravity.START | android.view.Gravity.TOP);parent.addView(t);return t;}
    private Button button(LinearLayout parent,String label,Runnable task){return BrandUi.button(parent,label,task,0,false);}
    private Button primary(LinearLayout parent,String label,Runnable task){return BrandUi.button(parent,label,task,0,true);}
    @Override public void onCreate(Bundle state){super.onCreate(state);if(Build.VERSION.SDK_INT>=33)setRecentsScreenshotEnabled(false);setTitle(R.string.ui_test_center_title);
        ScrollView scroll=new ScrollView(this);LinearLayout l=BrandUi.content(scroll);setContentView(scroll);
        BrandUi.heading(l,R.string.ui_test_center).setTextSize(24);
        text(l,"Diagnostic : contrôles locaux, observation du VPN et requêtes DNS de test vers example.com et des domaines publics de démonstration hors tunnel (Cloudflare et CleanBrowsing). Le trafic des autres applications n’est pas testé. Aucun historique de navigation ni envoi automatique de rapport.",16);
        run=primary(l,"Lancer tous les tests",this::start);
        summary=getString(R.string.ui_audit_no_tests);automatic=summary+"\n";campaignStatus=text(l,summary,16);campaignStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        campaignProgress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);campaignProgress.setMax(8);campaignProgress.setVisibility(View.GONE);campaignProgress.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);l.addView(campaignProgress,new LinearLayout.LayoutParams(-1,-2));
        result=text(l,"",14);result.setSaveEnabled(false);
        reportAvailability=text(l,"",14);reportAvailability.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        save=button(l,"Exporter le rapport",this::chooseSimpleExport);
        // No additional visible controls. Historical comparison/long-duration data remains exportable.
        comparisonStatus=new TextView(this);probeStatus=text(l,"",14);probeStatus.setVisibility(View.GONE);probeStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);enduranceStatus=new TextView(this);
        
        endurance().load();
        Object retained=getLastNonConfigurationInstance();
        if(retained instanceof Draft){Draft draft=(Draft)retained;automatic=draft.automatic;pendingExport=draft.pending;pendingImport=draft.pendingImport;completedReport=draft.completed;reference=draft.reference;current=draft.current;comparisonText=draft.comparisonText;summary=draft.summary;campaignStatus.setText(summary);startStats=draft.stats;startSnapshot=draft.snapshot;startAt=draft.at;startBattery=draft.battery;}
        else {captureBaseline();if(state!=null){automatic=getString(R.string.ui_audit_restore_lost)+"\n";summary=automatic.trim();renderCampaignSummary();campaignStatus.setText(summary);}}
        renderCampaignSummary();refreshComparison();updateReportButtons();
    }
    private ArrayAdapter<String> choiceAdapter(){
        return new ArrayAdapter<String>(this,android.R.layout.simple_spinner_item,CHOICES){
            private View wrap(View row){
                if(row instanceof TextView){TextView t=(TextView)row;t.setSingleLine(false);t.setMaxLines(Integer.MAX_VALUE);t.setTextSize(16);t.setMinimumHeight(dp(48));}
                return row;
            }
            @Override public View getView(int position,View convertView,ViewGroup parent){return wrap(super.getView(position,convertView,parent));}
            @Override public View getDropDownView(int position,View convertView,ViewGroup parent){return wrap(super.getDropDownView(position,convertView,parent));}
        };
    }
    // Shared workers may outlive this Activity. Recheck on each user action,
    // including the positive button of a previously opened dialog.
    private boolean operationBlocked(){
        if(!AuditCampaign.operationsBlocked(running,CAMPAIGN.busy(),preparingReport,REPORT_PREPARATION.get(),(pendingExport!=null||pendingImport),REPORT_IO.busy()))return false;
        Toast.makeText(this,"Un test ou un export est encore en cours.",Toast.LENGTH_SHORT).show();return true;
    }
    private void confirmStartEndurance(int minutes){
        if(operationBlocked())return;
        if(CAMPAIGN.busy()||endurance().isBusy()){Toast.makeText(this,R.string.endurance_busy,Toast.LENGTH_SHORT).show();return;}
        if(endurance().hasReport())new AlertDialog.Builder(this,R.style.PepouzDestructiveDialog).setTitle(R.string.ui_replace_report).setMessage(R.string.ui_replace_report_detail).setNegativeButton("Annuler",null).setPositiveButton("Remplacer",(d,w)->startEndurance(minutes)).show();
        else startEndurance(minutes);
    }
    private void confirmClearEndurance(){if(operationBlocked())return;if(endurance().isBusy()){Toast.makeText(this,R.string.endurance_busy,Toast.LENGTH_SHORT).show();return;}new AlertDialog.Builder(this,R.style.PepouzDestructiveDialog).setTitle(R.string.ui_clear_report).setMessage(R.string.ui_clear_report_detail).setNegativeButton("Annuler",null).setPositiveButton("Effacer",(d,w)->{if(endurance().isBusy()){Toast.makeText(this,R.string.endurance_busy,Toast.LENGTH_SHORT).show();return;}if(operationBlocked())return;endurance().clear();enduranceStatus.setText(endurance().status());}).show();}
    private void startEndurance(int minutes){if(operationBlocked())return;if(CAMPAIGN.busy()||!endurance().start(minutes)){Toast.makeText(this,R.string.endurance_busy,Toast.LENGTH_SHORT).show();return;}enduranceStatus.setText(endurance().status());}
    private void captureBaseline(){startStats=DnsVpn.diagnostics;startSnapshot=startStats.snapshot();startAt=SystemClock.elapsedRealtime();startBattery=battery();}
    private int battery(){return battery(this);}
    private static int battery(Context context){BatteryManager b=context.getSystemService(BatteryManager.class);int v=b==null?-1:b.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);return v>=0&&v<=100?v:-1;}
    private static String connectivity(Context context){try{ConnectivityManager c=context.getSystemService(ConnectivityManager.class);Network n=c==null?null:c.getActiveNetwork();NetworkCapabilities x=n==null?null:c.getNetworkCapabilities(n);if(x==null)return "indisponible";return "Wi-Fi="+x.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)+", mobile="+x.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)+", VPN="+x.hasTransport(NetworkCapabilities.TRANSPORT_VPN)+", validé="+x.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)+", DNS privé actif="+privateDns(c,n);}catch(RuntimeException e){return "indisponible";}}
    // The app UID is deliberately excluded from its own VPN. Android may hide
    // VPN networks from this UID; absence is therefore not proof of failure.
    // Export only booleans, never interfaces, addresses or browsing history.
    private static String vpnObservation(Context context){
        try {
            ConnectivityManager c=context.getSystemService(ConnectivityManager.class);
            if(c==null)return "indisponible";
            boolean vpnVisible=false,localDnsVisible=false;
            for(Network n:c.getAllNetworks()){
                NetworkCapabilities caps=c.getNetworkCapabilities(n);
                if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
                vpnVisible=true;
                LinkProperties link=c.getLinkProperties(n);
                if(link==null)continue;
                for(java.net.InetAddress dns:link.getDnsServers()){
                    byte[] address=dns.getAddress();
                    if(java.util.Arrays.equals(address,new byte[]{10,(byte)231,0,2})||
                       java.util.Arrays.equals(address,new byte[]{(byte)0xfd,0x42,0x42,0x50,0,0,0,0,0,0,0,0,0,0,0,2}))
                        localDnsVisible=true;
                }
            }
            return "VPN visible="+vpnVisible+"; DNS local attendu visible="+localDnsVisible+
                "; UID Pépouz’ exclu du tunnel; absence non concluante; trafic tiers non vérifié";
        }catch(RuntimeException e){return "indisponible; trafic tiers non vérifié";}
    }
    // Inspect only the fixed bundled control domains, never user DNS traffic.
    private static String filterObservation(RuleParser.Parsed controls,SecurityRulePublication.State live){
        java.util.List<String> unmatched=new java.util.ArrayList<>();
        int ads=0,security=0;
        for(String domain:controls.deny){
            FilterIndex.Decision decision=live.decision(domain);
            if(decision==FilterIndex.Decision.ADVERTISING)ads++;
            else if(decision==FilterIndex.Decision.ALLOW)unmatched.add(domain);
            else security++;
        }
        java.util.Collections.sort(unmatched);
        SecurityFeedManifest manifest=live.advertisingManifest;
        return "État Ads="+live.advertisingProtection.name()+
            "; génération signée="+(manifest==null?"non attestée":Long.toString(manifest.sequence()))+
            "; expiration UTC ms="+(manifest==null?"non attestée":Long.toString(manifest.expires()))+
            "; contrôles historiques Ads="+ads+"; autres blocages="+security+
            "; non bloqués="+unmatched.size()+"; domaines de contrôle non bloqués="+
            String.join(", ",unmatched.subList(0,Math.min(32,unmatched.size())))+
            "; octets index compact="+live.index.payloadBytes()+
            "; corpus signé distinct des contrôles historiques; aucune mesure de couverture globale";
    }
    private static String privateDns(ConnectivityManager c,Network n){if(Build.VERSION.SDK_INT<28)return "non applicable";LinkProperties p=c.getLinkProperties(n);return p==null?"inconnu":Boolean.toString(p.isPrivateDnsActive());}
    private void setRunning(boolean b){running=b;campaignProgress.setVisibility(b?View.VISIBLE:View.GONE);run.setEnabled(!b);updateReportButtons();}
    // Called on the main looper: tunnel lifecycle transitions cannot interleave.
    private static StabilityAudit.Sample stabilitySample(){
        NetworkDiagnostics session=DnsVpn.diagnostics;
        TcpHealth health=DnsVpn.tcpHealth;
        TcpHealth.State before=health.state();
        NetworkDiagnostics.PassiveTotals totals=session.passiveTotals();
        TcpHealth.State after=health.state();
        HomeUiState state=before!=after?HomeUiState.TRANSITION:
            HomeUiState.resolve(DnsVpn.active,DnsVpn.recovering,after,false,DnsVpn.dnsOutage);
        return new StabilityAudit.Sample(session,state,totals,SystemClock.elapsedRealtime());
    }
    private StabilityAudit.Sample endStabilitySample() throws InterruptedException {
        java.util.concurrent.FutureTask<StabilityAudit.Sample> task=new java.util.concurrent.FutureTask<>(TestCenterActivity::stabilitySample);
        Handler main=new Handler(Looper.getMainLooper());
        if(!main.post(task))return null;
        try{return task.get(1,java.util.concurrent.TimeUnit.SECONDS);}
        catch(java.util.concurrent.ExecutionException|java.util.concurrent.TimeoutException e){return null;}
        finally{task.cancel(false);main.removeCallbacks(task);}
    }
    private void phase(int number,String label){runOnUiThread(()->{if(!isFinishing()&&!isDestroyed()&&running&&!cancelling){campaignProgress.setProgress(number-1);campaignStatus.setText(getString(R.string.ui_audit_phase,number,8,label));}});}
    private void start(){if(running||preparingReport)return;if(operationBlocked())return;if(endurance().isBusy()){Toast.makeText(this,"Attendez la fin du test de durée.",Toast.LENGTH_LONG).show();return;}if(!CAMPAIGN.acquire()){Toast.makeText(this,getString(R.string.ui_audit_stop_previous),Toast.LENGTH_LONG).show();return;}
        try{completedReport=null;current=null;comparisonText="";refreshComparison();cancelling=false;campaignProgress.setProgress(0);probe().cancelUnfinished();probeStatus.setVisibility(View.GONE);captureBaseline();setRunning(true);campaignStatus.setText(R.string.ui_audit_starting);automatic=getString(R.string.ui_audit_starting)+"\n";result.setText("");run.setText(R.string.ui_tests_running);boolean consent=true;campaignContext=comparisonContext(consent);
        final StabilityAudit.Sample stabilityStart=stabilitySample();
        worker=new Thread(()->{
            SelfTest.Report r=new SelfTest.Report();
            String output,status; SelfTest.Report completed=null;
            try{
            long t=SystemClock.elapsedRealtime(),cpu=Debug.threadCpuTimeNanos();String pss=memorySnapshot().getMemoryStat("summary.total-pss");
            phase(1,"Contrôles internes");
            String filterEvidence="indisponible";
            try{RuleParser.Parsed p=RuleParser.parseBoth(getAssets().open("domains.txt"));SecurityRulePublication.State live=Rules.current();SelfTest.offline(r,p,live::blocked);filterEvidence=filterObservation(p,live);}catch(Exception|LinkageError|AssertionError e){r.add("LOCAL-SUITE",SelfTest.Status.FAIL,e.getClass().getSimpleName());}
            phase(2,"Moteur natif");
            for(int family:new int[]{4,6})for(boolean pipeline:new boolean[]{false,true})r.check("JNI-IP"+family+(pipeline?"-PIPELINE":"-MULTI"),()->{NativeSelfTest.family(family,pipeline);return (pipeline?16:8)+" échanges natifs synthétiques sur cet appareil";});
            phase(3,"Performances");SelfTest.benchmarks(r);
            phase(4,"Mémoire");
            // One coherent Android sample for all nine categories. Do not mix
            // pre- and post-cryptography measurements under the same snapshot.
            Debug.MemoryInfo mem=new Debug.MemoryInfo();Debug.getMemoryInfo(mem);
            MemoryAudit.run(r,()->new String[]{mem.getMemoryStat("summary.total-pss"),
                mem.getMemoryStat("summary.java-heap"),mem.getMemoryStat("summary.native-heap")});
            phase(5,"Sécurité locale");SecurityAudit.run(r,()->{
                SecurityRulePublication.State rules=Rules.current();
                return new SecurityAudit.FilterSample(rules);
            },()->{
                android.content.SharedPreferences prefs=getSharedPreferences("bp",0);
                return prefs.getLong("filters",0);
            },System::currentTimeMillis,()->AppExclusions.current(this).size(),
                ()->(getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP)!=0,
                ()->(getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC)!=0);
            phase(6,"Contrôles réseau");SelfTest.network(r,Net::resolve,SystemClock::elapsedRealtime,consent);
            String providerEvidence=consent&&!Thread.currentThread().isInterrupted()?Net.protectiveAudit(Net::exchangeDns):"Cyberprotection distante : non testée.\n";
            phase(7,"Stabilité");StabilityAudit.run(r,stabilityStart,this::endStabilitySample);
            String vpnEvidence=vpnObservation(this);
            phase(8,"Cyberprotection et sécurité Android");
            boolean baseComplete=AuditCampaign.complete(r);
            SelfTest.Report cyber=CyberSelfTest.run(getCacheDir().toPath());
            r.merge(cyber);
            UnifiedAudit.observe(r,"DEVICE-LOCK",DeviceSecurityCheck.lock(DeviceSecurityCheck.observe(()->{android.app.KeyguardManager m=getSystemService(android.app.KeyguardManager.class);return m==null?null:m.isDeviceSecure();})));
            UnifiedAudit.observe(r,"DEVICE-PATCH",DeviceSecurityCheck.patch(Build.VERSION.SECURITY_PATCH,DeviceSecurityCheck.observe(java.time.LocalDate::now)));
            UnifiedAudit.observe(r,"DEVICE-ENCRYPTION",DeviceSecurityCheck.encryption(DeviceSecurityCheck.observe(()->{android.app.admin.DevicePolicyManager m=getSystemService(android.app.admin.DevicePolicyManager.class);return m==null?null:m.getStorageEncryptionStatus();})));
            UnifiedAudit.observe(r,"DEVICE-ADMIN",DeviceSecurityCheck.administrators(DeviceSecurityCheck.observe(()->{android.app.admin.DevicePolicyManager m=getSystemService(android.app.admin.DevicePolicyManager.class);if(m==null)return null;java.util.List<android.content.ComponentName> active=m.getActiveAdmins();return active!=null&&!active.isEmpty();})));
            UnifiedAudit.observe(r,"DEVICE-ACCESSIBILITY",DeviceSecurityCheck.accessibility(DeviceSecurityCheck.observe(()->{android.view.accessibility.AccessibilityManager m=getSystemService(android.view.accessibility.AccessibilityManager.class);return m==null?null:m.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK).size();})));
            UnifiedAudit.observe(r,"DEVICE-ADB",DeviceSecurityCheck.usbDebugging(DeviceSecurityCheck.observe(()->android.provider.Settings.Global.getInt(getContentResolver(),android.provider.Settings.Global.ADB_ENABLED,-1))));
            for(String key:UnifiedAudit.MEMORY_KEYS)UnifiedAudit.memory(r,key,mem.getMemoryStat(key));
            UnifiedAudit.limits(r);
            boolean cancelled=Thread.currentThread().isInterrupted();
            output=r.text()+providerEvidence+"Observation filtres : "+filterEvidence+"\nObservation réseau Android : "+vpnEvidence+"\nDurée campagne ms : "+(SystemClock.elapsedRealtime()-t)+"\nCPU thread ms : "+(Debug.threadCpuTimeNanos()-cpu)/1000000+"\nPSS avant/après Kio (summary.total-pss) : "+pss+" / "+memorySnapshot().getMemoryStat("summary.total-pss")+"\nCampagne annulée : "+cancelled+"\n";
            status=UnifiedAudit.summary(r,cancelled,baseComplete);completed=cancelled?null:r;
            }catch(RuntimeException|LinkageError|AssertionError e){output=r.text()+"Campagne interrompue par une erreur interne.\n";status=AuditCampaign.summary(r,Thread.currentThread().isInterrupted(),true);completed=null;}
            finally{CAMPAIGN.release();}
            finishCampaign(output,status,completed);
        },"pepouze-self-test");worker.start();
        }catch(RuntimeException e){CAMPAIGN.release();finishCampaign("Démarrage impossible.\n","Démarrage impossible — aucun résultat.",null);}
    }
    private void finishCampaign(String output,String status,SelfTest.Report completed){runOnUiThread(()->{if(!isFinishing()&&!isDestroyed()){automatic=output+(cancelling&&completed!=null?"Annulation demandée avant publication — résultat non comparable.\n":"");completedReport=!cancelling&&UnifiedAudit.complete(completed)?completed:null;current=null;refreshComparison();summary=cancelling&&completed!=null?"Annulation demandée avant publication — résultat non comparable.":status;renderCampaignSummary();campaignStatus.setText(summary);setRunning(false);run.setText("Lancer tous les tests");worker=null;if(completedReport!=null){probe().arm();refreshMemoryInstruction();}}});
    }
    private String comparisonContext(boolean consent){String link=connectivity(this);if("indisponible".equals(link)||DnsVpn.recovering)return "";return BuildConfig.VERSION_CODE+":"+Build.VERSION.SDK_INT+":"+DnsVpn.active+":"+consent+":"+link;}
    private void refreshComparison(){comparisonStatus.setText(!comparisonText.isEmpty()?comparisonText:reference==null?getString(R.string.ui_audit_comparison_empty):current==reference?"Référence sélectionnée. Lancez un nouveau test.":current==null?"Référence conservée. Terminez un test complet.":getString(R.string.ui_audit_comparison_ready));}
    private void confirmComparison(){
        if(operationBlocked())return;
        if(reference==null||current==null||reference==current){refreshComparison();return;}
        final AuditComparison.Campaign a=reference,b=current;
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Conditions de comparaison")
            .setMessage(R.string.ui_audit_confirm_conditions)
            .setNegativeButton("Annuler",null).setPositiveButton("Confirmer et comparer",(d,w)->{if(!resumed||operationBlocked()||reference!=a||current!=b)return;comparisonText=AuditComparisonText.render(a,b);refreshComparison();}).create();
        previewDialog=dialog;dialog.setOnDismissListener(d->{if(previewDialog==dialog)previewDialog=null;});dialog.show();
    }
    private static Debug.MemoryInfo memorySnapshot(){Debug.MemoryInfo m=new Debug.MemoryInfo();Debug.getMemoryInfo(m);return m;}
    private static String memoryDetails(Debug.MemoryInfo m){StringBuilder b=new StringBuilder("Mémoire Android (Kio, catégories non nécessairement additives):");for(String key:new String[]{"summary.java-heap","summary.native-heap","summary.code","summary.stack","summary.graphics","summary.private-other","summary.system","summary.total-pss","summary.total-swap"})b.append("\n").append(key).append(": ").append(m.getMemoryStat(key));return b.toString();}
    private void updateReportButtons(){boolean enabled=!running&&!preparingReport&&pendingExport==null&&completedReport!=null;save.setEnabled(enabled);reportAvailability.setVisibility(enabled?View.GONE:View.VISIBLE);if(!enabled)reportAvailability.setText(running?R.string.ui_audit_wait_tests:preparingReport?R.string.ui_audit_wait_preparation:pendingExport!=null?R.string.ui_audit_wait_destination:R.string.ui_audit_no_tests);}
    private void chooseImport(){
        if(!resumed||operationBlocked())return;
        if(current==null){Toast.makeText(this,getString(R.string.ui_audit_import_need_test),Toast.LENGTH_LONG).show();return;}
        pendingImport=true;
        try{startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),IMPORT);}
        catch(RuntimeException e){pendingImport=false;Toast.makeText(this,getString(R.string.ui_audit_picker_unavailable),Toast.LENGTH_LONG).show();}
    }
    private void receiveImport(int code,Intent data){
        boolean expected=pendingImport;pendingImport=false;
        if(code!=RESULT_OK)return;
        if(!expected||current==null){Toast.makeText(this,getString(R.string.ui_audit_import_interrupted),Toast.LENGTH_LONG).show();return;}
        if(operationBlocked())return;
        final Uri source=data==null?null:data.getData();
        if(source==null||!"content".equals(source.getScheme())||source.getAuthority()==null){Toast.makeText(this,"Source non autorisée",Toast.LENGTH_LONG).show();return;}
        final AuditComparison.Campaign local=current;
        final Context app=getApplicationContext();
        final long token=++reportGeneration;
        if(!REPORT_PREPARATION.compareAndSet(false,true))return;
        preparingReport=true;updateReportButtons();run.setEnabled(false);
        try{importWorker=new Thread(()->{
            AuditExport.Prepared value=null;
            try(InputStream input=app.getContentResolver().openInputStream(source)){
                if(input!=null)value=AuditExport.portableComparison(input,local);
            }catch(IOException|RuntimeException ignored){}finally{REPORT_PREPARATION.set(false);}
            final AuditExport.Prepared output=value;
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed())return;
                importWorker=null;
                preparingReport=false;updateReportButtons();run.setEnabled(!running);
                if(!resumed||token!=reportGeneration||current!=local)return;
                if(output==null){Toast.makeText(this,getString(R.string.ui_audit_import_invalid),Toast.LENGTH_LONG).show();return;}
                deliverReport(7,output);
            });
        },"bp-campaign-import");importWorker.start();}catch(RuntimeException e){importWorker=null;REPORT_PREPARATION.set(false);preparingReport=false;updateReportButtons();run.setEnabled(!running);Toast.makeText(this,"Import indisponible",Toast.LENGTH_LONG).show();}
    }
    private void chooseSimpleExport(){
        if(operationBlocked())return;
        new AlertDialog.Builder(this).setTitle("Exporter le rapport")
            .setItems(new String[]{"Partager le texte","Copier le texte","Enregistrer un TXT","Enregistrer un ZIP"},
                (d,i)->prepareReport(new int[]{1,0,2,5}[i]))
            .setNegativeButton("Annuler",null).show();
    }
    private void chooseExport(){
        if(operationBlocked())return;
        String[] formats=completedReport==null?new String[]{"TXT — rapport complet","ZIP — rapport texte et manifeste"}:current==null?new String[]{"TXT — rapport complet","JSON — résultats automatiques","CSV — résultats automatiques","ZIP — tous les formats"}:new String[]{"TXT — rapport complet","JSON — résultats automatiques","CSV — résultats automatiques","ZIP — tous les formats","Campagne portable — référence non authentifiée"};
        new AlertDialog.Builder(this).setTitle("Format du rapport").setItems(formats,(d,i)->prepareReport(completedReport==null&&i==1?5:i+2)).setNegativeButton("Annuler",null).show();
    }
    private void prepareReport(int action){
        if(!resumed||running||preparingReport||pendingExport!=null)return;
        if(operationBlocked())return;
        if(action==2&&REPORT_IO.busy()){Toast.makeText(this,"Enregistrement déjà en cours",Toast.LENGTH_SHORT).show();return;}
        // Views and MemoryProbe belong to the main thread. Capture immutable values before dispatch.
        StringBuilder manualText=new StringBuilder();
        for(String item:MANUAL)manualText.append(item).append(" : Non vérifié automatiquement\n");
        final String manualReport=manualText.toString(), observations="", campaign=automatic+(comparisonText.isEmpty()?"":"\n"+comparisonText), memoryReport=probe().report();
        final NetworkDiagnostics baselineStats=startStats;
        final NetworkDiagnostics.Snapshot baselineSnapshot=startSnapshot;
        final long baselineAt=startAt;
        final int baselineBattery=startBattery;
        final Context app=getApplicationContext();
        final SelfTest.Report structured=completedReport;
        final AuditComparison.Campaign portable=current;
        final long token=++reportGeneration;
        if(!REPORT_PREPARATION.compareAndSet(false,true)){Toast.makeText(this,"Préparation déjà en cours",Toast.LENGTH_SHORT).show();return;}
        preparingReport=true;updateReportButtons();run.setEnabled(false);
        try{preparationWorker=new Thread(()->{
            AuditExport.Prepared value=null;
            try{RuleParser.checkInterrupted();if(action==6)value=AuditExport.portable(portable);else{String text=report(app,campaign,memoryReport,manualReport,observations,baselineStats,baselineSnapshot,baselineAt,baselineBattery);value=AuditExport.prepare(action,text,structured);}RuleParser.checkInterrupted();}catch(IOException|RuntimeException ignored){value=null;}finally{REPORT_PREPARATION.set(false);}
            final AuditExport.Prepared output=value;
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed())return;
                preparationWorker=null;preparingReport=false;updateReportButtons();run.setEnabled(!running);
                if(!resumed||token!=reportGeneration)return;
                if(output==null){Toast.makeText(this,"Impossible de préparer le rapport.",Toast.LENGTH_LONG).show();return;}
                deliverReport(action,output);
            });
        },"bp-report-prepare");preparationWorker.start();}catch(RuntimeException e){preparationWorker=null;REPORT_PREPARATION.set(false);preparingReport=false;updateReportButtons();run.setEnabled(!running);Toast.makeText(this,"Impossible de préparer le rapport.",Toast.LENGTH_LONG).show();}
    }
    private void deliverReport(int action,AuditExport.Prepared output){
        ScrollView scroll=new ScrollView(this);
        TextView content=new TextView(this);content.setText(output.preview);content.setTextIsSelectable(true);content.setSaveEnabled(false);content.setPadding(dp(16),dp(8),dp(16),dp(8));scroll.addView(content);
        previewDialog=new AlertDialog.Builder(this).setTitle("Vérifiez le rapport avant de l’exporter").setView(scroll)
            .setNegativeButton("Annuler",null).setPositiveButton(action==0?"Copier":action==1?"Partager":"Enregistrer",(d,w)->commitExport(action,output)).create();
        previewDialog.setOnDismissListener(d->previewDialog=null);previewDialog.show();
    }
    private void commitExport(int action,AuditExport.Prepared output){
        if(!resumed||operationBlocked())return;
        try{
            if(action==0){if(PrivacyUi.copySensitive(this,"Rapport Pépouz'",output.preview)&&Build.VERSION.SDK_INT<33)Toast.makeText(this,"Rapport copié",Toast.LENGTH_SHORT).show();}
            else if(action==1){Intent i=new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,output.preview).putExtra(Intent.EXTRA_SUBJECT,"Rapport Pépouz'");startActivity(Intent.createChooser(i,"Partager le rapport"));}
            else{pendingExport=output.bytes;updateReportButtons();Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(output.mime).putExtra(Intent.EXTRA_TITLE,"Pepouze-rapport-"+BuildConfig.VERSION_NAME+output.extension);startActivityForResult(i,EXPORT);}
        }catch(RuntimeException e){pendingExport=null;updateReportButtons();Toast.makeText(this,"Impossible d’exporter le rapport.",Toast.LENGTH_LONG).show();}
    }
    // Called on the existing report-preparation worker, never on the UI thread.
    private static String installedApkSha256(Context app){
        try(InputStream in=new FileInputStream(app.getApplicationInfo().sourceDir)){
            java.security.MessageDigest digest=java.security.MessageDigest.getInstance("SHA-256");
            byte[] buffer=new byte[8192];int n;
            while((n=in.read(buffer))!=-1){RuleParser.checkInterrupted();if(n==0)throw new IOException("No progress");digest.update(buffer,0,n);}
            StringBuilder hex=new StringBuilder(64);
            for(byte b:digest.digest()){hex.append(Character.forDigit((b>>>4)&15,16));hex.append(Character.forDigit(b&15,16));}
            return hex.toString();
        }catch(IOException|java.security.GeneralSecurityException|RuntimeException e){return "indisponible";}
    }
    private static String report(Context app,String automatic,String memoryReport,String manualReport,String observations,NetworkDiagnostics startStats,NetworkDiagnostics.Snapshot startSnapshot,long startAt,int startBattery){StringBuilder b=new StringBuilder("PEPOUZE TEST REPORT v2\n");SimpleDateFormat fmt=new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'",Locale.ROOT);fmt.setTimeZone(TimeZone.getTimeZone("UTC"));b.append("APK SHA-256: ").append(installedApkSha256(app)).append('\n');b.append("UTC: ").append(fmt.format(new Date())).append("\nVersion: ").append(BuildConfig.VERSION_NAME).append(" / ").append(BuildConfig.VERSION_CODE).append("\nAndroid API: ").append(Build.VERSION.SDK_INT).append("\nModèle: ").append(Build.MODEL).append("\nABI: ").append(Arrays.toString(Build.SUPPORTED_ABIS)).append('\n');
        boolean vpnActive=DnsVpn.active,vpnRecovering=DnsVpn.recovering,dnsOutage=DnsVpn.dnsOutage;
        TcpHealth.State tcp=DnsVpn.tcpHealth.state();
        HomeUiState tunnelState=HomeUiState.resolve(vpnActive,vpnRecovering,tcp,false,dnsOutage);
        b.append("VPN actif: ").append(vpnActive).append(" | reprise: ").append(vpnRecovering).append(" | TCP: ").append(tcp).append(" | panne DNS: ").append(dnsOutage).append("\nRéseau vu par Pépouz' (hors tunnel): ").append(connectivity(app)).append("\n");
        Rules.ChoiceView choiceView=Rules.choiceView(app);
        SecurityRulePublication.State rules=choiceView.actual;
        b.append(choiceView.reportText(tunnelState.full()));
        b.append("Les états de cyberprotection de l’index décrivent uniquement la liste locale ; le profil DNS distant ci-dessous est une couche distincte.\n");
        b.append("Profil DNS du tunnel (observation locale) : ").append(DnsVpn.routeObservation()).append("\n");
        // Historical check evidence is distinct from the currently installed generation.
        // Old installations may have a timestamp but no recorded trigger or sequence.
        android.content.SharedPreferences signedChecks=app.getSharedPreferences("bp",0);
        for(String family:new String[]{"advertising","security"}){
            String key="signed_"+family+"_checked";
            b.append("Dernière vérification signée (").append(family.equals("advertising")?"publicité":"sécurité").append(") : ");
            try{
                long at=signedChecks.getLong(key,0),sequence=signedChecks.getLong(key+"_sequence",0);
                String trigger=signedChecks.getString(key+"_trigger","");
                if(at<=0||at>System.currentTimeMillis())b.append("non attestée");
                else{
                    b.append("UTC ms=").append(at).append(" ; génération vérifiée=");
                    if(sequence>0)b.append(sequence);else b.append("non enregistrée");
                    b.append(" ; déclenchement=").append("manual".equals(trigger)?"manuel":"scheduled".equals(trigger)?"automatique":"non enregistré");
                }
            }catch(ClassCastException invalid){b.append("données indisponibles");}
            b.append('\n');
        }

        b.append("Index courant entrées compactées de blocage/exception (par couche): ").append(rules.index.denyCount()).append(" / ").append(rules.index.allowCount()).append("\nIndex tableaux utiles octets: ").append(rules.index.payloadBytes()).append("\nDernière actualisation filtres (epoch ms): ").append(app.getSharedPreferences("bp",0).getLong("filters",0)).append(" (ancien mécanisme ; 0 = aucune date enregistrée, sans incidence sur les vérifications signées ci-dessus)\n");
        b.append("\n").append(automatic).append("\nCOMPTEURS RÉELS (passifs, cumulés depuis le dernier tunnel)\n");NetworkDiagnostics d=DnsVpn.diagnostics;NetworkDiagnostics.Snapshot end=d.snapshot();boolean same=d==startStats;
        Debug.MemoryInfo memory=memorySnapshot();
        b.append("Même instance de tunnel depuis le début de l’observation: ").append(same).append("\nDurée observation ms: ").append(SystemClock.elapsedRealtime()-startAt).append("\nBatterie début/fin (%): ").append(startBattery).append(" / ").append(battery(app)).append(" (non attribuable à Pépouz' seul)\nPSS actuel Kio (summary.total-pss): ").append(memory.getMemoryStat("summary.total-pss")).append("\n").append(memoryDetails(memory)).append("\n").append(end.details()).append("\n");
        String[] channels={"UDP4","UDP6","TCP4","TCP6"};for(int i=0;i<4;i++){long[] x=end.rows[i];b.append(channels[i]).append(" total=").append(x[0]).append(" bloquées=").append(x[1]).append(" échecs=").append(x[2]).append(" moyenne_ms=").append(x[0]==0?"N/A":end.mean(i)).append(" max_ms=").append(x[4]).append(" rejets=").append(x[5]).append(" pertes=").append(x[6]);if(same)b.append(" delta_total=").append(AuditCampaign.delta(startSnapshot.rows[i][0],x[0])).append(" delta_blocages=").append(AuditCampaign.delta(startSnapshot.rows[i][1],x[1]));b.append('\n');}
        b.append("\n").append(memoryReport).append("\n").append(((PepouzeApp)app).enduranceProbe().report()).append("\n");
        b.append("Sessions TCP v4/v6: ").append(Arrays.toString(end.sessions)).append("\nPaquets invalides/non pris en charge: ").append(end.invalidPackets).append("\n\nRECETTE MANUELLE (déclarations utilisateur, non vérifiées automatiquement)\n");b.append(manualReport);b.append("Observations : ").append(observations).append("\n\nLIMITES : les tests internes ne traversent pas le TUN; les compteurs passifs ne prouvent pas à eux seuls un échange précis. Aucun taux de blocage réel ni garantie 100 %. Pas de journal de navigation.\n");return b.toString();}
    @Override protected void onActivityResult(int request,int code,Intent data){
        super.onActivityResult(request,code,data);
        if(request==IMPORT){receiveImport(code,data);return;}
        if(request!=EXPORT)return;
        byte[] value=pendingExport;pendingExport=null;updateReportButtons();
        if(code!=RESULT_OK)return;
        if(value==null){Toast.makeText(this,getString(R.string.ui_audit_export_lost),Toast.LENGTH_LONG).show();return;}
        if(data==null||data.getData()==null){Toast.makeText(this,"Destination indisponible",Toast.LENGTH_LONG).show();return;}
        Context app=getApplicationContext();Uri destination=data.getData();
        if(!"content".equals(destination.getScheme())||destination.getAuthority()==null){Toast.makeText(this,"Destination non autorisée",Toast.LENGTH_LONG).show();return;}
        Handler main=new Handler(Looper.getMainLooper());
        // The chosen provider may be remote/slow. No Activity captured by the worker.
        try {
            if(!REPORT_IO.exportBytes(value,()->app.getContentResolver().openOutputStream(destination,"wt"),
                    ()->app.getContentResolver().openInputStream(destination),
                    ok->main.post(()->Toast.makeText(app,ok?"Rapport enregistré":"Échec de l’enregistrement : fichier éventuellement incomplet",Toast.LENGTH_LONG).show())))
                Toast.makeText(this,"Enregistrement déjà en cours",Toast.LENGTH_SHORT).show();
        }catch(RuntimeException e){Toast.makeText(this,"Échec de l’enregistrement",Toast.LENGTH_LONG).show();}
    }
    private void refreshMemoryInstruction(){
        if(!resumed||running||completedReport==null)return;
        probeStatus.setText(probe().status());
        probeStatus.setVisibility(View.VISIBLE);
    }
    @Override protected void onResume(){super.onResume();resumed=true;probe().setStatusListener(this::refreshMemoryInstruction);refreshMemoryInstruction();if(enduranceStatus!=null)enduranceStatus.setText(endurance().status());}
    @Override protected void onPause(){resumed=false;reportGeneration++;probe().setStatusListener(null);if(preparationWorker!=null)preparationWorker.interrupt();if(importWorker!=null)importWorker.interrupt();if(previewDialog!=null)previewDialog.dismiss();super.onPause();}
    @Override protected void onDestroy(){Thread t=worker;if(t!=null)t.interrupt();if(preparationWorker!=null)preparationWorker.interrupt();if(importWorker!=null)importWorker.interrupt();super.onDestroy();}
}
