package fr.pepouz.app;
import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.*;
import java.io.*;
import java.util.concurrent.*;

public final class DnsVpn extends VpnService {
    static volatile boolean active=false;
    static volatile boolean recovering=false;
    static volatile boolean dnsOutage=false;
    /** Android's "private DNS" set to a provider by name. Android then sends every name to that provider through the VPN,
     * where it can never be reached: with the tunnel up, the whole phone loses the Internet and nothing is filtered.
     * The tunnel stays down, the service waits and says why; it comes back by itself when the setting is changed. */
    static volatile boolean privateDns=false;
    // Queried only on a user command, never by the packet path or periodic watchdog.
    private static volatile java.lang.ref.WeakReference<DnsVpn> instance=new java.lang.ref.WeakReference<>(null);
    @Override public void onCreate(){super.onCreate();instance=new java.lang.ref.WeakReference<>(this);}
    /** Close the TUN before requesting service destruction: Android binds to an
     * established VPN, so stopService alone cannot release that binding. */
    static boolean stopNow(Context context){
        if(Looper.myLooper()!=Looper.getMainLooper())throw new IllegalStateException("main thread required");
        DnsVpn service=instance.get();
        if(service!=null&&!service.destroyed){
            service.stopping=true;
            service.recovering=false;service.stopWaitingForDns();
            service.cancelPauseWakeup();
            MAIN.removeCallbacks(service.resumePause);
            MAIN.removeCallbacks(service.recover);
            service.unwatchNetwork();
            service.closeTunnel();
            service.leaveForeground();
        }
        return context.stopService(new Intent(context,DnsVpn.class));
    }
    /** No live service: neither a tunnel, a recovery nor a pause in progress. */
    static boolean idle(){DnsVpn service=instance.get();return !active&&!recovering&&(service==null||service.destroyed||service.stopping);}
    /** Android drops a notification posted before the user allowed them: show the current one again. */
    static void showNotificationAgain(){
        DnsVpn service=instance.get();
        if(service==null||service.destroyed||!service.foreground)return;
        int message=service.lastNotificationMessage;service.lastNotificationMessage=0;service.updateTunnelNotification(message);
    }
    private static boolean strictPrivateDns(android.net.LinkProperties link){
        return Build.VERSION.SDK_INT>=28&&link!=null&&link.getPrivateDnsServerName()!=null;
    }
    /** Read on the real network: this application is outside its own tunnel. Unknown without a network, then observed as soon as there is one. */
    private boolean strictPrivateDns(){
        try{
            ConnectivityManager networks=getSystemService(ConnectivityManager.class);
            Network network=networks==null?null:networks.getActiveNetwork();
            return network!=null&&strictPrivateDns(networks.getLinkProperties(network));
        }catch(RuntimeException unavailable){return false;}
    }
    private ConnectivityManager.NetworkCallback privateDnsWatch; // main looper only
    private int waitForAutomaticDns(){
        MAIN.removeCallbacks(recover);recovering=false;closeTunnel();privateDns=true;
        getSharedPreferences("bp",0).edit().remove("vpn_error").apply();
        updateTunnelNotification(R.string.private_dns_detail);RefreshJob.protectionChanged(this);
        if(privateDnsWatch!=null)return START_STICKY;
        final ConnectivityManager networks=getSystemService(ConnectivityManager.class);
        privateDnsWatch=new ConnectivityManager.NetworkCallback(){
            @Override public void onLinkPropertiesChanged(Network network,android.net.LinkProperties link){
                if(privateDnsWatch!=this||stopping||!privateDns||strictPrivateDns(link))return;
                stopWaitingForDns();applyChoice(false,true);
            }
        };
        try{networks.registerDefaultNetworkCallback(privateDnsWatch,MAIN);}
        catch(RuntimeException unavailable){privateDnsWatch=null;/* the button of the home page starts it again */}
        return START_STICKY;
    }
    private void stopWaitingForDns(){
        privateDns=false;ConnectivityManager.NetworkCallback watch=privateDnsWatch;privateDnsWatch=null;
        if(watch!=null)try{getSystemService(ConnectivityManager.class).unregisterNetworkCallback(watch);}catch(RuntimeException ignored){}
    }
    static boolean lockdownNow(){DnsVpn service=instance.get();return service!=null&&!service.destroyed&&service.systemLockdown();}
    // Observed user exclusions on the established tunnel, not pending preferences.
    static volatile boolean excludedAppsApplied=false;
    static volatile java.util.Set<String> appliedAppExclusions=java.util.Collections.emptySet();
    static volatile TcpHealth tcpHealth=new TcpHealth();
    static { tcpHealth.stop(); }
    static volatile NetworkDiagnostics diagnostics=new NetworkDiagnostics();
    private ParcelFileDescriptor tun,readerStop; private Thread reader; private ThreadPoolExecutor workers, tcpWorkers;
    private volatile long generation;
    private ConnectivityManager connectivity; private ConnectivityManager.NetworkCallback callback;
    private volatile Resolver resolver;
    private volatile int dnsRouteChoice;
    // Publish route and resolver under one monitor; readers never observe a mixed pair.
    private synchronized void publishResolver(Resolver replacement,int route){
        replacement.nearby(this::askOwnNetwork);
        resolver=replacement;dnsRouteChoice=route;
    }
    /** Local observation only; an installed resolver is not proof of a successful
     * remote exchange or a threat blocked by an upstream provider. */
    // Configuration snapshot only, not a per-query success or protection guarantee.
    static boolean protectiveRouteConfigured(){
        DnsVpn service=instance.get();
        if(service==null)return false;
        synchronized(service){
            return active&&!recovering&&!dnsOutage&&!service.destroyed&&!service.stopping
                    &&service.resolver!=null&&service.dnsRouteChoice==1&&service.requestedDnsRoute()==1;
        }
    }
    /** The backup recognises far fewer dangerous sites: the interface must not claim full protection. */
    static boolean threatsWeakened(){
        DnsVpn service=instance.get();Resolver r=service==null?null:service.resolver;
        return r!=null&&protectiveRouteConfigured()&&r.weakened();
    }
    static String routeObservation(){
        DnsVpn service=instance.get();
        if(service==null)return "Tunnel absent";
        synchronized(service){
            if(!active||service.destroyed||service.stopping||service.resolver==null)return "Tunnel inactif";
            int observed=service.dnsRouteChoice;
            if(observed!=service.requestedDnsRoute())return "Transition de profil DNS";
            if(observed==1)return "Cloudflare Security / CleanBrowsing Security : route configurée"
                    +(dnsOutage?" ; panne DNS prolongée observée":" ; succès distant et blocages non attestés par ce constat");
            return "DNS standard : Cloudflare / Google";
        }
    }
    private synchronized Resolver currentRouteResolver(long token)throws IOException{
        Resolver r=resolver;
        if(generation!=token||stopping||r==null||dnsRouteChoice!=requestedDnsRoute())throw new IOException("Profil DNS modifié");
        return r;
    }
    private synchronized void requireCurrentRoute(Resolver r,long token)throws IOException{
        if(generation!=token||stopping||r!=resolver||dnsRouteChoice!=requestedDnsRoute())throw new IOException("Profil DNS modifié");
    }
    private final TunnelRecovery recovery=new TunnelRecovery();
    private long healthySince;
    private final Runnable watchdog=new Runnable(){public void run(){
        if(stopping||tun==null)return;
        // Reconstruct only on an effective route change, not on ordinary list refresh.
        // The packet path also checks the choice before and after resolution.
        if(H4Admission.routeEnabled((BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute()){
            // Swap the resolver without interrupting the TUN or local filters.
            try{
                final int route=requestedDnsRoute();
                Resolver replacement=new Resolver(H4Admission.tunnelUpstream(route!=0,false,(BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE),
                        SystemClock::elapsedRealtime,()->Rules.current().generation());
                replacement.diagnostics(diagnostics);
                publishResolver(replacement,route);
            }catch(IOException unavailable){MAIN.postDelayed(this,1000);return;}
        }
        Resolver r=resolver;
        // An upstream outage is not a broken TUN. Keep local filtering and bounded retries.
        boolean outage=r!=null&&r.prolongedOutage();
        dnsOutage=outage; // one notification refresh below, even on an outage transition
        if(r!=null){
            boolean healthy=r.healthTick();
            long now=SystemClock.elapsedRealtime();
            if(!healthy)healthySince=now;
            else if(now-healthySince>=60000)recovery.reset();
        }
        refreshTunnelNotification();
        Rules.recoverFilters(DnsVpn.this,SystemClock.elapsedRealtime());
        MAIN.postDelayed(this,5000);
    }};
    // All tunnel transitions are serialized on the main looper.
    private void tunnelFailed(long token,String reason){
        if(generation!=token||stopping)return;
        recoverTunnel(reason);
    }
    private void recoverTunnel(String reason){
        MAIN.removeCallbacks(recover);
        closeTunnel();getSharedPreferences("bp",0).edit().putString("vpn_error",reason).apply();
        // Never call prepare() here: when another VPN has just replaced this one, it would take the place back.
        // The delayed attempt checks the choice first, and onRevoke has cancelled it by then.
        long delay=recovery.nextDelay(stopping);
        if(delay>0){recovering=true;updateTunnelNotification(R.string.protection_reconnecting);MAIN.postDelayed(recover,delay);}
        else{Notifications.protectionEvent(this,true,true);finish();}
    }
    private volatile boolean stopping;
    private volatile boolean destroyed; // guarded revoke/destroy transition
    private final Runnable recover=()->{if(!stopping&&recovering&&tun==null){if(AutoStart.canResume(this)&&AutoStart.remaining(this)==0)startTunnel(true);else applyChoice();}};
    private void watchNetwork(){
        if(callback!=null)return;
        connectivity=getSystemService(ConnectivityManager.class);
        if(connectivity==null)return;
        callback=new ConnectivityManager.NetworkCallback(){
            private final java.util.Map<Network,Integer> known=new java.util.HashMap<>();
            @Override public void onAvailable(Network n){if(!known.containsKey(n)){known.put(n,-1);changed();}}
            @Override public void onLost(Network n){if(known.remove(n)!=null)changed();}
            @Override public void onLinkPropertiesChanged(Network n,android.net.LinkProperties link){
                if(callback==this&&!stopping&&active&&strictPrivateDns(link))waitForAutomaticDns();
            }
            @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities caps){
                int next=(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?1:0)|(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)?2:0);
                Integer before=known.put(n,next);if(before==null||before!=next)changed();
            }
            private void changed(){if(callback!=this||stopping)return;Resolver r=resolver;if(r!=null)r.networkChanged();}
        };
        // To the application that owns a VPN, Android gives its own tunnel as the default network: a default callback
        // never hears about Wi-Fi or mobile data. A request excludes VPNs unless told otherwise: these are the real networks.
        try{connectivity.registerNetworkCallback(new android.net.NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),callback,MAIN);}catch(RuntimeException e){callback=null;}
    }
    /** Router, printer or office server: ask the resolver given by the network itself, as Android would.
     * Reached only for names that do not exist on the Internet. This application is outside its own tunnel. */
    private byte[] askOwnNetwork(byte[] q)throws IOException{
        ConnectivityManager networks=getSystemService(ConnectivityManager.class);
        Network own=networks==null?null:networks.getActiveNetwork();
        android.net.LinkProperties link=own==null?null:networks.getLinkProperties(own);
        java.util.List<java.net.InetAddress> servers=link==null?java.util.Collections.<java.net.InetAddress>emptyList():link.getDnsServers();
        Dns.Question question=Dns.question(q);
        if(question==null)throw new IOException("Requête DNS invalide");
        for(int i=0;i<Math.min(2,servers.size());i++){
            try(java.net.DatagramSocket socket=new java.net.DatagramSocket()){
                own.bindSocket(socket);socket.connect(servers.get(i),53);
                socket.send(new java.net.DatagramPacket(q,q.length));
                long until=SystemClock.elapsedRealtime()+1500;byte[] room=new byte[4096];
                for(long left=1500;left>0;left=until-SystemClock.elapsedRealtime()){
                    socket.setSoTimeout((int)left);
                    java.net.DatagramPacket answer=new java.net.DatagramPacket(room,room.length);socket.receive(answer);
                    byte[] r=java.util.Arrays.copyOf(room,answer.getLength());
                    if(Dns.validResponse(q,r))return r;
                }
            }catch(java.net.SocketTimeoutException silent){/* the next server of the same network, if any */}
            catch(IOException unavailable){if(Thread.currentThread().isInterrupted())throw unavailable;}
        }
        // Nobody here knows this name, and it exists nowhere else.
        return Dns.denied(q,question);
    }
    private void unwatchNetwork(){if(callback!=null){try{connectivity.unregisterNetworkCallback(callback);}catch(RuntimeException ignored){}callback=null;}}

    private static final Handler MAIN=new Handler(Looper.getMainLooper());
    static final String RELOAD="fr.pepouz.RELOAD";
    static final String BOOT_RESUME="fr.pepouz.BOOT_RESUME";
    static final String USER_CHOICE="fr.pepouz.USER_CHOICE";
    private final Runnable resumePause=()->applyChoice(false,true);
    // Best-effort wakeup during sleep, without exact-alarm permission. The service
    // timer and boot/sticky deliveries use the same persisted choice and deadline.
    private PendingIntent pauseWakeup(){
        return PendingIntent.getBroadcast(this,45,new Intent(this,BootReceiver.class).setAction(BootReceiver.PAUSE_WAKEUP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
    }
    private void cancelPauseWakeup(){
        try{AlarmManager alarms=getSystemService(AlarmManager.class);if(alarms!=null)alarms.cancel(pauseWakeup());}catch(RuntimeException ignored){}
    }
    private void schedulePauseWakeup(long remaining){
        try{AlarmManager alarms=getSystemService(AlarmManager.class);if(alarms!=null)alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,SystemClock.elapsedRealtime()+remaining,pauseWakeup());}catch(RuntimeException ignored){}
    }
    private boolean systemLockdown(){
        if(Build.VERSION.SDK_INT<29)return false;
        try{return isLockdownEnabled();}catch(RuntimeException unavailable){return true;}
    }
    private boolean foreground; // main looper only
    private void enterForeground(int message){
        Notifications.channels(this);
        startForeground(1,tunnelNotification(message));foreground=true;lastNotificationMessage=message;
    }
    private void leaveForeground(){foreground=false;stopForeground(true);}
    /** Ordered end of this service. The instance can live a little longer while Android still holds it. */
    private int finish(){
        cancelPauseWakeup();MAIN.removeCallbacks(resumePause);MAIN.removeCallbacks(recover);stopWaitingForDns();
        stopping=true;recovering=false;closeTunnel();leaveForeground();stopSelf();
        return START_NOT_STICKY;
    }
    private int applyChoice(){return applyChoice(false,false);}
    /** automatic: nobody has just asked for it (end of a pause, restart, restoration). */
    private int applyChoice(boolean reconstruct,boolean automatic){
        MAIN.removeCallbacks(resumePause);
        if(stopping||destroyed)return START_NOT_STICKY;
        if(!AutoStart.requested(this))return finish();
        boolean lockdown=systemLockdown();
        long remaining=AutoStart.remaining(this);
        if(remaining>0&&lockdown){
            // Android blocks traffic outside the VPN; do not intentionally tear it down.
            AutoStart.finishPause(this);
            android.widget.Toast.makeText(this,R.string.ui_pause_lockdown,android.widget.Toast.LENGTH_LONG).show();
            remaining=0;
        }
        if(remaining>0){
            recovering=false;MAIN.removeCallbacks(recover);stopWaitingForDns();closeTunnel();
            try{enterForeground(R.string.ui_pause_active);}
            catch(RuntimeException unavailable){
                getSharedPreferences("bp",0).edit().putString("vpn_error","Reprise automatique indisponible").apply();
                return finish();
            }
            getSharedPreferences("bp",0).edit().remove("vpn_error").apply();
            schedulePauseWakeup(remaining);
            MAIN.postDelayed(resumePause,remaining);
            return START_STICKY;
        }
        cancelPauseWakeup();
        if(AutoStart.hasPause(this))AutoStart.finishPause(this);
        if(automatic&&tun==null&&!recovering&&AutoStart.otherVpn(this)){
            // The user started another VPN meanwhile. Taking its place needs a gesture, never a timer.
            Notifications.protectionEvent(this,false,false);return finish();
        }
        if(!AutoStart.canResume(this)){
            getSharedPreferences("bp",0).edit().putString("vpn_error","Autorisation VPN nécessaire").apply();
            Notifications.protectionEvent(this,true,false);return finish();
        }
        if(recovering||tun!=null)return START_STICKY;
        recovery.reset();return startTunnel(reconstruct);
    }
    @Override public int onStartCommand(Intent intent,int flags,int id){
        if(destroyed)return START_NOT_STICKY;
        String action=intent==null?null:intent.getAction();
        // Turning on "always-on VPN" in Android is an explicit request to be protected.
        if(SERVICE_INTERFACE.equals(action)&&!AutoStart.requested(this))AutoStart.remember(this,true);
        // Android ends the application if an accepted start never reaches the foreground, even one that only stops.
        if(!foreground)try{enterForeground(AutoStart.remaining(this)>0?R.string.ui_pause_active:R.string.tcp_starting);}
        catch(RuntimeException refused){
            getSharedPreferences("bp",0).edit().putString("vpn_error","Démarrage automatique indisponible").apply();
            Notifications.protectionEvent(this,true,true);return finish();
        }
        // A stopped instance can stay bound by Android for a moment: a choice made meanwhile still counts.
        if(stopping){if(!AutoStart.requested(this))return finish();stopping=false;recovery.reset();}
        // Every delivery (including sticky/system restarts) rechecks the latest user choice.
        if(RELOAD.equals(action)&&AutoStart.canResume(this)
                &&AutoStart.remaining(this)==0&&tun!=null&&!recovering){
            // A confirmed reload is a recovery-capable reconstruction, not a cold start.
            closeTunnel();return applyChoice(true,false);
        }
        return BOOT_RESUME.equals(action)?applyChoice(false,true):applyChoice();
    }
    static boolean warningMessage(int message){
        return message==R.string.ui_weak_threats||message==R.string.ui_partial_threats||message==R.string.ui_partial_ads||message==R.string.dns_outage||message==R.string.dns_outage_udp_only||message==R.string.tcp_degraded||message==R.string.experimental_no_filter_title||message==R.string.error_title;
    }
    /** Last state observed by the running service; presentation only. */
    static int shownMessage(){DnsVpn service=instance.get();return service==null?0:service.lastNotificationMessage;}
    static int notificationIcon(int message){
        if(message==R.string.ui_filters_active)return R.drawable.ic_pepouz_notify_active;
        if(message==R.string.ui_pause_active)return R.drawable.ic_pepouz_notify_pause;
        if(message==R.string.experimental_no_filter_title||message==R.string.error_title||message==R.string.private_dns_detail)return R.drawable.ic_pepouz_notify_error;
        if(warningMessage(message))return R.drawable.ic_pepouz_notify_warning;
        if(message==R.string.ui_filters_checking)return R.drawable.ic_pepouz_notify_unknown;
        return R.drawable.ic_pepouz_notify_progress;
    }
    private static int notificationColor(int message){
        if(message==R.string.ui_filters_active)return R.color.visage_active_bg;
        if(message==R.string.ui_pause_active)return R.color.visage_paused_bg;
        if(message==R.string.experimental_no_filter_title||message==R.string.error_title||message==R.string.private_dns_detail)return R.color.visage_error_bg;
        if(warningMessage(message))return R.color.visage_limited_bg;
        return R.color.visage_active_bg;
    }
    private Notification tunnelNotification(int message){
        int title=message;String body=getString(R.string.ui_starting_detail);
        if(message==R.string.ui_filters_active)body=getString(excludedAppsApplied?R.string.brand_active_detail:R.string.ui_protection_normal);
        else if(message==R.string.ui_pause_active)body=PauseText.clock(AutoStart.remaining(this),java.time.ZonedDateTime.now());
        else if(message==R.string.ui_filters_checking)body=getString(R.string.notification_unknown_message);
        else if(message==R.string.experimental_no_filter_title)body=getString(R.string.notification_incident_message);
        else if(message==R.string.private_dns_detail){title=R.string.error_title;body=getString(message);}
        else if(message==R.string.error_title)body=getString(R.string.notification_incident_message);
        else if(message==R.string.ui_weak_threats||message==R.string.ui_partial_threats||message==R.string.ui_partial_ads){title=R.string.ui_filters_partial;body=getString(message);}
        else if(message==R.string.dns_outage||message==R.string.dns_outage_udp_only){title=R.string.dns_outage;body=getString(R.string.dns_outage_detail);}
        else if(message==R.string.tcp_degraded)body=getString(R.string.notification_incident_message);
        else if(message==R.string.protection_reconnecting)body=getString(R.string.brand_reconnecting_detail);
        else title=R.string.tcp_starting;
        Notification.Builder builder=new Notification.Builder(this,"vpn").setOnlyAlertOnce(true).setSmallIcon(notificationIcon(message))
                .setColor(getColor(notificationColor(message))).setShowWhen(false)
                .setContentTitle(getString(title)).setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body)).setOngoing(true)
                .setContentIntent(Notifications.main(this));
        if(message==R.string.ui_pause_active)builder.addAction(Notifications.action(this,QuickAction.RESUME,R.string.ui_resume_now));
        else if(active||recovering)builder.addAction(Notifications.action(this,QuickAction.PAUSE,R.string.pause_protection));
        return builder.build();
    }
    private void tcpReady(long token,TcpHealth health,int family){
        health.ready(family);MAIN.post(()->{if(generation==token&&active&&health.state()==TcpHealth.State.READY)refreshTunnelNotification();});
    }
    private void degradeTcp(long token,TcpHealth health){
        if(!health.fail())return;
        MAIN.post(()->{if(generation==token&&active){if(tcpWorkers!=null)tcpWorkers.shutdownNow();refreshTunnelNotification();}});
    }
    private void refreshTunnelNotification(){
        if(!active||stopping)return;
        TcpHealth.State tcp=tcpHealth.state();
        int message;
        switch(HomeUiState.resolve(active,recovering,tcp,false,dnsOutage)){
            case DNS_OUTAGE_UDP_ONLY: message=R.string.dns_outage_udp_only;break;
            case DNS_OUTAGE: message=R.string.dns_outage;break;
            case DEGRADED: message=R.string.tcp_degraded;break;
            case ACTIVE:
                Rules.ChoiceView view=Rules.choiceView(this);
                boolean settled=view.stable&&!view.securityMismatch()&&!view.advertisingMismatch()
                        &&!Rules.securityExceptionsPending()&&!Rules.securityExceptionsWriteFailed();
                switch(HomeUiState.ACTIVE.coverage(settled,view.actual.loaded,view.actual.advertisingActive(),
                        HomeUiState.securityCoverage(view.actual.protection==SecurityRulePublication.Protection.ACTIVE,
                            H4Admission.APPROVED_ROUTE,protectiveRouteConfigured()),view.actual.protection!=SecurityRulePublication.Protection.ACTIVE&&threatsWeakened())){
                    case BOTH: message=R.string.ui_filters_active;break;
                    case WEAKENED: message=R.string.ui_weak_threats;break;
                    case PARTIAL: message=view.actual.advertisingActive()?R.string.ui_partial_threats:R.string.ui_partial_ads;break;
                    case NONE: message=R.string.experimental_no_filter_title;break;
                    default: message=R.string.ui_filters_checking;break;
                }
                break;
            case TRANSITION: message=R.string.ui_filters_checking;break;
            default: message=R.string.tcp_starting;
        }
        updateTunnelNotification(message);
    }
    private volatile int lastNotificationMessage;
    private boolean lastNotificationExceptions;
    private void updateTunnelNotification(int message){
        boolean exceptions=message==R.string.ui_filters_active&&excludedAppsApplied;
        if(lastNotificationMessage==message&&lastNotificationExceptions==exceptions)return;
        NotificationManager nm=getSystemService(NotificationManager.class);
        if(nm!=null)try{nm.notify(1,tunnelNotification(message));lastNotificationMessage=message;lastNotificationExceptions=exceptions;}catch(SecurityException ignored){}
    }
    private int requestedDnsRoute(){
        if(!H4Admission.routeEnabled((BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE))return 0;
        if(!Rules.securityRequested(this))return 0;
        // Security exceptions no longer exist; an old saved list must never suspend resolution.
        return 1;
    }
    // A heavy page asks for dozens of names at once, twice each (IPv4 and IPv6). On a slow mobile network a short queue or
    // an early surrender leaves holes in the page. Android itself waits five seconds before giving up on a name.
    private static final int WORKERS=8,WAITING=256;private static final long PATIENCE_MS=4000;
    private int startTunnel(boolean retry){
        try{
            enterForeground(R.string.tcp_starting);Notifications.clearProtectionEvent(this);
            if(VpnService.prepare(this)!=null)throw new IOException("Autorisation VPN nécessaire");
            if(strictPrivateDns())return waitForAutomaticDns();
            stopWaitingForDns();
            Builder b=new Builder().setSession(getString(R.string.app_name)).setMtu(Packet.MTU).setBlocking(true).addAddress("10.231.0.1",32).addDnsServer("10.231.0.2").addRoute("10.231.0.2",32).addAddress("fd42:4250::1",128).addDnsServer("fd42:4250::2").addRoute("fd42:4250::2",128);
            // Android treats a VPN as a paid connection unless told otherwise: "Wi-Fi only" backups and
            // updates of every other application would silently stop. Follow the real network instead.
            if(Build.VERSION.SDK_INT>=29)b.setMetered(false);
            b.setConfigureIntent(Notifications.main(this));
            // Own HTTPS requests use the physical network and its DNS, not the tunnel.
            b.addDisallowedApplication(getPackageName());
            boolean userExclusion=false;
            java.util.Set<String> applied=new java.util.HashSet<>();
            for(String pkg:AppExclusions.current(this)) {
                if(!pkg.equals(getPackageName()))try{b.addDisallowedApplication(pkg);userExclusion=true;applied.add(pkg);}catch(android.content.pm.PackageManager.NameNotFoundException ignored){}
            }
            tun=b.establish();if(tun==null||stopping)throw new IOException("VPN indisponible");
            appliedAppExclusions=java.util.Collections.unmodifiableSet(applied);
            excludedAppsApplied=userExclusion;
            final long token=++generation;final ParcelFileDescriptor fd=tun;
            final int route=requestedDnsRoute();
            final Resolver localResolver=new Resolver(H4Admission.tunnelUpstream(
                    route!=0,false,(BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE),
                    SystemClock::elapsedRealtime,()->Rules.current().generation());publishResolver(localResolver,route);watchNetwork();
            workers=new ThreadPoolExecutor(WORKERS,WORKERS,30,TimeUnit.SECONDS,new ArrayBlockingQueue<>(WAITING));workers.allowCoreThreadTimeOut(true);
            tcpWorkers=new ThreadPoolExecutor(2,2,30,TimeUnit.SECONDS,new ArrayBlockingQueue<>(8));tcpWorkers.allowCoreThreadTimeOut(true);
            final NetworkDiagnostics stats=NetworkDiagnostics.forTunnel(((PepouzApp)getApplication()).advertisingCounter());diagnostics=stats;localResolver.diagnostics(stats);
            final TcpHealth health=new TcpHealth();tcpHealth=health;
            final ThreadPoolExecutor tcpPool=tcpWorkers;
            ThreadPoolExecutor pool=workers;recovering=false;active=true;getSharedPreferences("bp",0).edit().remove("vpn_error").apply();RefreshJob.protectionChanged(this);
            // A private pipe wakes the blocking poll on shutdown without periodic
            // 500 ms polling. On descriptor exhaustion keep the proven timed path.
            ParcelFileDescriptor[] wake=null;
            try{wake=ParcelFileDescriptor.createPipe();}catch(IOException unavailable){/* timed fallback */}
            final ParcelFileDescriptor wakeRead=wake==null?null:wake[0];
            readerStop=wake==null?null:wake[1]; // only the main-thread lifecycle owns the writer
            try{
                reader=new Thread(()->loop(fd,wakeRead,pool,tcpPool,token,stats,health),"bp-tun");reader.start();
            }catch(RuntimeException|Error failure){closeQuietly(wakeRead);closeQuietly(readerStop);readerStop=null;throw failure;}
            healthySince=SystemClock.elapsedRealtime();MAIN.removeCallbacks(watchdog);MAIN.postDelayed(watchdog,5000);return START_STICKY;
        }catch(Exception e){
            // Read by the user in "À propos" and by the support: a sentence first, the technical word after it.
            String reason="Démarrage impossible ("+e.getClass().getSimpleName()+")";
            if(retry){recoverTunnel(reason);return recovering?START_STICKY:START_NOT_STICKY;}
            getSharedPreferences("bp",0).edit().putString("vpn_error",reason).apply();Notifications.protectionEvent(this,true,true);return finish();
        }
    }
    private static void closeQuietly(ParcelFileDescriptor fd){if(fd!=null)try{fd.close();}catch(IOException ignored){}}
    private void loop(ParcelFileDescriptor fd,ParcelFileDescriptor wakeRead,ThreadPoolExecutor pool,ThreadPoolExecutor tcpPool,long token,NetworkDiagnostics stats,TcpHealth health){
        TcpVpnWorker tcp4=null,tcp6=null;
        String phase="rules-load";
        try{
            Rules.retireSecurityExceptions(this);Rules.load(this);phase="tun-open";if(generation!=token)return;FileInputStream in=new FileInputStream(fd.getFileDescriptor());FileOutputStream out=new FileOutputStream(fd.getFileDescriptor());byte[] buf=new byte[Packet.MTU + 1];
            try{
                TcpVpnWorker.Send output=packet->{synchronized(out){if(generation==token&&health.running())out.write(packet);}};
                java.util.function.Consumer<Throwable> failure=e->degradeTcp(token,health);
                tcp4=new TcpVpnWorker(4,MultiTcpTransport.nativeEngine(),tcpPool,q->resolveDns(q,token,stats,NetworkDiagnostics.TCP4),output,()->generation==token&&health.running(),failure,SystemClock::elapsedRealtime,stats,()->tcpReady(token,health,4));
                tcp6=new TcpVpnWorker(6,MultiTcpTransport.nativeEngine(),tcpPool,q->resolveDns(q,token,stats,NetworkDiagnostics.TCP6),output,()->generation==token&&health.running(),failure,SystemClock::elapsedRealtime,stats,()->tcpReady(token,health,6));
            }catch(RuntimeException|LinkageError e){degradeTcp(token,health);}
            // The read end belongs to this worker until finally. Closing the
            // sole writer produces persistent POLLHUP even before poll begins.
            phase="tun-poll";
            android.system.StructPollfd ready=new android.system.StructPollfd();
            ready.fd=fd.getFileDescriptor();
            ready.events=(short)android.system.OsConstants.POLLIN;
            android.system.StructPollfd stop=new android.system.StructPollfd();
            if(wakeRead!=null){
                stop.fd=wakeRead.getFileDescriptor();
                stop.events=(short)android.system.OsConstants.POLLIN;
            }
            android.system.StructPollfd[] watched=wakeRead==null?new android.system.StructPollfd[]{ready}:new android.system.StructPollfd[]{ready,stop};
            while(generation==token&&!Thread.currentThread().isInterrupted()){
                phase="tun-poll";
                int events=android.system.Os.poll(watched,wakeRead==null?500:-1);
                if(generation!=token||Thread.currentThread().isInterrupted()||(wakeRead!=null&&stop.revents!=0))break;
                if(events==0)continue;
                if((ready.revents&android.system.OsConstants.POLLIN)==0)break;
                phase="tun-read";
                int n=in.read(buf);if(n<0)break;if(n>Packet.MTU){stats.invalidPacket(PacketReason.SIZE);continue;}
                int family=TcpIpPacket.family(buf,n);if(family!=0){TcpVpnWorker w=family==4?tcp4:tcp6;if(!health.running()||w==null){stats.dropped(NetworkDiagnostics.channel(true,family));}else w.offer(buf,n);continue;}
                Packet p=Packet.parse(buf,n);if(p==null){stats.invalidPacket(PacketReason.classify(buf,n));continue;}Dns.Question q=Dns.question(p.query);if(q==null){stats.invalidPacket(PacketReason.DNS_INVALID);continue;}
                final int channel=NetworkDiagnostics.channel(false,p.ipv6?6:4);
                long queued=SystemClock.elapsedRealtime();
                Runnable task=()->{if(generation!=token||Thread.currentThread().isInterrupted())return;byte[] r;try{if(SystemClock.elapsedRealtime()-queued>PATIENCE_MS){stats.rejected(channel);throw new IOException("Requête expirée");}r=resolveDns(p.query,token,stats,channel,q);}catch(Exception e){r=Dns.error(p.query,q,2);}send(out,p,r,q,token);};
                try{pool.execute(task);}catch(RejectedExecutionException e){stats.rejected(channel);send(out,p,Dns.error(p.query,q,2),q,token);}
            }
        }catch(Exception | LinkageError e){if(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE)android.util.Log.e("PepouzVpnLifecycle","Tunnel worker failed phase="+phase+" type="+e.getClass().getSimpleName(),e);/* Recovery and error publication are serialized by tunnelFailed on MAIN. */}finally{closeQuietly(wakeRead);if(tcp4!=null)tcp4.close();if(tcp6!=null)tcp6.close();MAIN.post(()->tunnelFailed(token,"Tunnel interrompu"));}
    }
    private byte[] resolveDns(byte[] query,long token,NetworkDiagnostics stats,int channel)throws IOException{
        return resolveDns(query,token,stats,channel,null);
    }
    private byte[] resolveDns(byte[] query,long token,NetworkDiagnostics stats,int channel,Dns.Question parsed)throws IOException{
        // Never allow a worker from a retired TUN to use a replacement tunnel's resolver.
        Resolver r=currentRouteResolver(token);
        byte[] answer=DnsPolicy.resolveCurrent(query,Rules::current,r,stats,channel,SystemClock::elapsedRealtime,parsed);
        requireCurrentRoute(r,token);
        return answer;
    }
    private void send(FileOutputStream out,Packet p,byte[] r,Dns.Question q,long token){
        // Respect the client UDP limit and MTU. TCP is handled locally when available.
        r=Dns.fitUdp(p.query,q,r,p.maxDnsSize());
        synchronized(out){if(generation!=token)return;try{out.write(p.response(r));}catch(IOException e){MAIN.post(()->tunnelFailed(token,"Écriture du tunnel interrompue"));}}
    }
    @Override public void onRevoke(){
        synchronized(this){if(destroyed)return;stopping=true;AutoStart.remember(this,false);}
        // Another VPN or Android's own settings ended the protection: say so, without offering to undo it.
        MAIN.post(()->{if(destroyed)return;
            // The reader may have reported the closed tunnel first: that is not a failure to repair.
            getSharedPreferences("bp",0).edit().remove("vpn_error").apply();
            Notifications.protectionEvent(this,false,false);finish();
        });
    }
    private void closeTunnel(){MAIN.removeCallbacks(watchdog);unwatchNetwork();generation++;tcpHealth.stop();active=false;dnsOutage=false;resolver=null;excludedAppsApplied=false;appliedAppExclusions=java.util.Collections.emptySet();if(workers!=null)workers.shutdownNow();if(tcpWorkers!=null)tcpWorkers.shutdownNow();tcpWorkers=null;closeQuietly(readerStop);readerStop=null;if(reader!=null)reader.interrupt();if(tun!=null)try{tun.close();}catch(IOException ignored){}tun=null;workers=null;reader=null;((PepouzApp)getApplication()).advertisingCounter().checkpointSoon();}
    @Override public void onDestroy(){synchronized(this){destroyed=true;stopping=true;}recovering=false;stopWaitingForDns();if(instance.get()==this)instance.clear();
        if(!AutoStart.hasPause(this))cancelPauseWakeup();MAIN.removeCallbacks(resumePause);MAIN.removeCallbacks(recover);unwatchNetwork();closeTunnel();leaveForeground();RefreshJob.protectionChanged(this);super.onDestroy();}
}
