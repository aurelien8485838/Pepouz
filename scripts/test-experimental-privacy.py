#!/usr/bin/env python3
"""Additional experimental/source qualification on top of current shared release policy."""
import importlib.util
import unittest
from pathlib import Path
spec = importlib.util.spec_from_file_location('production_privacy', Path(__file__).with_name('test-android-privacy.py'))
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

class ExperimentalPrivacy(policy.PrivacyPolicy):

    def test_debug_manifest_exact_qualification_scope(self):
        import xml.etree.ElementTree as ET
        root=ET.parse(policy.ROOT/'app/src/debug/AndroidManifest.xml').getroot()
        def verify(m):
            self.assertEqual(m.tag,'manifest')
            self.assertFalse(m.attrib)
            self.assertEqual([x.tag for x in m],['application'])
            app=m[0]
            self.assertFalse(app.attrib)
            self.assertEqual(len(app),3)
            expected={
                '.TestCenterActivity': {policy.A+'name':'.TestCenterActivity',policy.A+'exported':'false',policy.A+'screenOrientation':'portrait'},
                '.DohRecipeActivity': {policy.A+'name':'.DohRecipeActivity',policy.A+'exported':'true'},
                '.VpnRecipeActivity': {policy.A+'name':'.VpnRecipeActivity',policy.A+'exported':'true'},
            }
            self.assertTrue(all(x.tag=='activity' and not list(x) for x in app))
            self.assertEqual({x.get(policy.A+'name'):x.attrib for x in app},expected)
        verify(root)
        root.find("application/activity[@"+policy.A+"name='.TestCenterActivity']").set(policy.A+'exported','true')
        with self.assertRaises(AssertionError): verify(root)
        # Even a non-exported qualification center is forbidden in release.
        m=self.manifest()
        ET.SubElement(m.find('application'),'activity',{policy.A+'name':'.TestCenterActivity',policy.A+'exported':'false'})
        with self.assertRaises(AssertionError): self.assert_manifest(m)

    def test_local_qualification_signer_fingerprint(self):
        from unittest.mock import patch
        spec=importlib.util.spec_from_file_location('phone_builder',policy.ROOT/'scripts/build-j3-local-phone-preview.py')
        builder=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        pin='AB'*32
        good='Verifies\nSigner #1 certificate SHA-256 digest: '+pin+'\n'
        with patch.object(builder.subprocess,'check_output',return_value=good):
            self.assertEqual(builder.signer_fingerprint('apksigner','test.apk',{}),pin.lower())
        for bad in ('Verifies\n',good+'Signer #2 certificate SHA-256 digest: '+pin+'\n','Signer #1 certificate SHA-256 digest: aa\n'):
            with patch.object(builder.subprocess,'check_output',return_value=bad):
                with self.assertRaises(ValueError): builder.signer_fingerprint('apksigner','test.apk',{})
        s=(policy.ROOT/'scripts/build-j3-local-phone-preview.py').read_text()
        self.assertIn('if qualification_key is not None and pin!=a.qualification_cert_sha256.lower():',s)
        self.assertLess(s.index('raise ValueError("Qualification signer certificate mismatch'),s.index('output.mkdir()'))
        self.assertIn('env.pop(key, None)',s)
        self.assertIn('"--ks-pass","env:"+QUALIFICATION_PASSWORDS[0]',s)
        self.assertIn('refusing silent fallback to temporary debug signer',s)

    def test_boot_receiver_is_private_and_narrow(self):
        self.assert_manifest(self.manifest())
        for attribute,value in (('exported','true'),('directBootAware','true')):
            with self.subTest(attribute=attribute):
                m=self.manifest();m.find('application/receiver').set(policy.A+attribute,value)
                with self.assertRaises(AssertionError):self.assert_manifest(m)
        import xml.etree.ElementTree as ET
        m=self.manifest();ET.SubElement(m.find('application/receiver/intent-filter'),'action',{policy.A+'name':'other'})
        with self.assertRaises(AssertionError):self.assert_manifest(m)
        # The historical non-boot manifest contract remains strict by default.
        with self.assertRaises(AssertionError):policy.check_manifest(self.manifest())

    def test_boot_guard_and_explicit_choice_lifecycle(self):
        boot=(policy.JAVA/'BootReceiver.java').read_text()
        pref=(policy.JAVA/'AutoStart.java').read_text()
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        main=(policy.JAVA/'MainActivity.java').read_text()
        self.assertLess(boot.index('if(!boot&&!wake&&!updated)return;'),boot.index('RefreshJob.schedule(context)'))
        self.assertLess(boot.index('else if(!AutoStart.canResume(context))return;'),boot.index('context.startForegroundService('))
        self.assertIn('setAction(DnsVpn.BOOT_RESUME)',boot)
        self.assertIn('getBoolean(KEY,false)',pref)
        self.assertIn('requested(context) && VpnService.prepare(context)==null',pref)
        self.assertIn('inProcess=false;',pref)
        self.assertIn('putBoolean(KEY,enabled)',pref)
        self.assertIn('.putString(PAUSE,Long.toString(wallDeadline)).commit()',pref)
        self.assertIn('if(!AutoStart.canResume(this))',vpn)
        self.assertIn('applyChoice(false,true):applyChoice();',vpn)
        self.assertIn('if(recovering||tun!=null)return START_STICKY;',vpn)
        self.assertIn('if(AutoStart.canResume(this)&&AutoStart.remaining(this)==0)',vpn)
        self.assertIn('stopping=true;AutoStart.remember(this,false);',vpn)
        self.assertLess(main.index('boolean saved=AutoStart.remember(this,false)'),main.index('DnsVpn.stopNow(this)',main.index('boolean saved=AutoStart.remember(this,false)')))
        stop=vpn.split('static boolean stopNow(Context context)',1)[1].split('static boolean lockdownNow()',1)[0]
        self.assertLess(stop.index('service.stopping=true'),stop.index('service.closeTunnel()'))
        self.assertLess(stop.index('service.closeTunnel()'),stop.index('context.stopService('))
        self.assertIn('MAIN.removeCallbacks(service.recover)',stop)
        self.assertIn('MAIN.removeCallbacks(service.resumePause)',stop)
        self.assertIn('service.unwatchNetwork()',stop)
        start=main.split('private void startVpn(){',1)[1].split('private void maybeAskNotifications()',1)[0]
        self.assertLess(start.index('AutoStart.remember(this,true)'),start.index('deliverChoice()'))
        self.assertIn('AutoStart.pause(this,minutes)',main)
        self.assertIn('minutes={5,15,30,60}',main)
        self.assertIn('if(!validDuration(duration)||!requested(context)',pref)
        self.assertIn('getLong(PAUSE_DURATION,PAUSE_MS)',pref)
        self.assertIn('SystemClock.elapsedRealtime()',pref)
        self.assertIn('Math.min(duration,wall-current)',pref)
        self.assertIn('setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP',vpn)
        self.assertNotIn('setExact',vpn)
        self.assertIn('MAIN.removeCallbacks(resumePause)',vpn)
        self.assertIn('if(remaining>0&&lockdown)',vpn)
        self.assertIn('java.lang.ref.WeakReference<DnsVpn>',vpn)
        watchdog=vpn.split('private final Runnable watchdog=',1)[1].split('private void tunnelFailed',1)[0]
        self.assertNotIn('systemLockdown()',watchdog)
        self.assertIn('if(wake&&!AutoStart.hasPause(context))return;',boot)
        self.assertIn('PendingIntent.getBroadcast(this,45,new Intent(this,BootReceiver.class)',vpn)
        self.assertIn('if(AutoStart.hasPause(this))AutoStart.finishPause(this)',vpn)
        notification=vpn.split('private Notification tunnelNotification',1)[1].split('private void tcpReady',1)[0]
        self.assertEqual(notification.count('builder.addAction('),2)
        for action in notification.splitlines():
            if 'builder.addAction(' in action:
                self.assertIn('Notifications.action(this,QuickAction.',action)
        self.assertNotIn('PendingIntent.',notification)
        for forbidden in ('startActivity(', 'Net.', 'openConnection(', 'new Thread', 'requestPermissions('):
            self.assertNotIn(forbidden,boot)

    def test_vpn_is_a_good_neighbour_and_never_stuck(self):
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        # Other applications keep their "Wi-Fi only" work: the tunnel follows the cost of the real network.
        self.assertIn('if(Build.VERSION.SDK_INT>=29)b.setMetered(false);',vpn)
        # Every accepted foreground start is honoured before any decision to stop.
        command=vpn.split('public int onStartCommand(',1)[1].split('static boolean warningMessage',1)[0]
        self.assertLess(command.index('if(!foreground)try{enterForeground('),command.index('if(stopping)'))
        self.assertIn('stopping=false;recovery.reset();',command)
        self.assertNotIn('if(stopping)return',command)
        self.assertEqual(vpn.count('startForeground(1,'),1);self.assertEqual(vpn.count('stopForeground(true)'),1)
        # prepare() replaces another VPN: automatic paths look first, and the failure path never calls it.
        choice=vpn.split('private int applyChoice(boolean reconstruct,boolean automatic)',1)[1].split('@Override public int onStartCommand',1)[0]
        self.assertLess(choice.index('AutoStart.otherVpn(this)'),choice.index('AutoStart.canResume(this)'))
        failure=vpn.split('private void recoverTunnel(String reason)',1)[1].split('private volatile boolean stopping',1)[0]
        self.assertNotIn('VpnService.prepare',failure)
        revoke=vpn.split('public void onRevoke()',1)[1].split('private void closeTunnel',1)[0]
        self.assertIn('Notifications.protectionEvent(this,false,false)',revoke);self.assertNotIn('prepare(',revoke.replace('// ',''))
        restore=(policy.JAVA/'AutoStart.java').read_text().split('static boolean restore(',1)[1].split('static boolean canResume(',1)[0]
        self.assertLess(restore.index('otherVpn(context)'),restore.index('canResume(context)'))
        self.assertIn('if(id==FILTER)AutoStart.restore(this);',(policy.JAVA/'RefreshJob.java').read_text())

    def test_reopening_and_updating_leave_no_stale_window_or_text(self):
        main=(policy.JAVA/'MainActivity.java').read_text()
        notes=(policy.JAVA/'Notifications.java').read_text()
        self.assertIn('FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP',notes)
        self.assertEqual(self.manifest().find('application/activity').get(policy.A+'launchMode'),'singleTop')
        self.assertIn('if(prefs.getInt("wording",0)==BuildConfig.VERSION_CODE)return;',main)
        self.assertIn('if(allowed&&!notificationsAllowed)DnsVpn.showNotificationAgain();',main)
        self.assertIn('if(selectedTab==MainTab.APPS&&appChoices==null||selectedTab==MainTab.EXCEPTIONS)loadApps();',main)
        updates=(policy.JAVA/'Updates.java').read_text()
        self.assertIn('PackageManager.GET_SIGNATURES | (Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : 0)',updates)

    def test_date_put_right_brings_filters_back(self):
        rules=(policy.JAVA/'Rules.java').read_text().split('static void recoverFilters(',1)[1].split('static boolean needsInitialFilterCheck',1)[0]
        self.assertIn('||seen.advertisingActive()||!runtime.usesSignedAdvertising()',rules);self.assertIn('elapsed-lastRecovery<60000)return;',rules)
        self.assertIn('runtime.recoverAdvertising();',rules);self.assertNotIn('publicationCompleted',rules);self.assertNotIn('download',rules.lower())

    def test_named_private_dns_never_cuts_the_phone(self):
        vpn=(policy.JAVA/'DnsVpn.java').read_text();main=(policy.JAVA/'MainActivity.java').read_text()
        start=vpn.split('private int startTunnel(',1)[1]
        self.assertLess(start.index('if(strictPrivateDns())return waitForAutomaticDns();'),start.index('b.establish()'))
        self.assertIn('active&&strictPrivateDns(link))waitForAutomaticDns();',vpn) # changed while the protection runs
        self.assertIn('stopWaitingForDns();applyChoice(false,true);',vpn) # comes back by itself, never over another VPN
        self.assertEqual(vpn.count('stopWaitingForDns();'),6)
        self.assertIn('!error.isEmpty()||DnsVpn.privateDns',main)

    def test_automatic_refresh_plan_and_network_constraints(self):
        job=(policy.JAVA/'RefreshJob.java').read_text()
        plan=(policy.JAVA/'RefreshPlan.java').read_text()
        main=(policy.JAVA/'MainActivity.java').read_text()
        for marker in ('JobInfo.Builder(FILTER,n).setRequiredNetworkType(network(false))',
                '.setPeriodic(FILTER_PERIOD_MS).setPersisted(true)',
                'JobInfo.Builder(APK,n).setRequiredNetworkType(network(true))',
                '.setPeriodic(APK_PERIOD_MS).setPersisted(true)',
                'JobInfo.Builder(FILTER_NOW,n).setRequiredNetworkType(network(false))',
                'Rules.needsInitialFilterCheck(c)','waiting!=null&&waiting.getNetworkType()==job.getNetworkType()||j.schedule(job)==JobScheduler.RESULT_SUCCESS',
                # Excluded from its own tunnel, the application would wait for ever for a network that Android does not grant it.
                'DnsVpn.active||DnsVpn.recovering?JobInfo.NETWORK_TYPE_NONE:unmetered?JobInfo.NETWORK_TYPE_UNMETERED:JobInfo.NETWORK_TYPE_ANY','cm!=null&&cm.getActiveNetwork()!=null&&!cm.isActiveNetworkMetered()',
                'if(!signed&&fetchFilters(id,','if(checksApp(id)&&(id==MANUAL||appDue(','if(!known(id))return false;',
                'jobFinished(p,retry)'):
            self.assertIn(marker,job)
        self.assertIn('return job==APK||job==MANUAL;',plan)
        self.assertIn('if(AutoStart.requested(c))ensure(j,new JobInfo.Builder(GUARD,n).setPeriodic(GUARD_PERIOD_MS)',job)
        self.assertIn('if(id==GUARD){AutoStart.restore(this);return false;}',job) # no network, no download, no wake-up of its own
        self.assertEqual((policy.JAVA/'DnsVpn.java').read_text().count('RefreshJob.protectionChanged(this)'),3) # started, stopped, waiting for the private DNS setting
        self.assertIn('if(job!=FILTER&&job!=FILTER_NOW)return false;',plan)
        self.assertIn('now<lastSuccess',plan)
        self.assertIn('RefreshJob.schedule(this)',main)
        self.assertEqual(main.count('RefreshJob.manual(this)'),1) # one explicit action, in About
        self.assertIn('View.ACCESSIBILITY_LIVE_REGION_POLITE',main)
        self.assertNotIn('initial_refresh',main)
        self.assertNotIn('renewSecurity(',job) # no approved online specialized endpoint yet

    def test_refresh_completion_preserves_retry_and_cancel_semantics(self):
        job=(policy.JAVA/'RefreshJob.java').read_text()
        done=job.split('@Override protected void done(){',1)[1].split('if(id==MANUAL)record(this,',1)[0]
        # Every execution must end with jobFinished, cancelled and replaced ones included: until 2026-12-25 a replaced
        # job said nothing and Android 15 kept the phone awake. Only the latest one may speak to the user.
        ordered=('boolean latest=running.ended(id,this),retry=true;','if(!isCancelled())try{get();retry=false;}',
                 'catch(InterruptedException interrupted){Thread.currentThread().interrupt();}','catch(ExecutionException failed)',
                 'if(id==MANUAL&&latest&&!isCancelled())','if(!destroyed)jobFinished(p,retry);')
        self.assertNotIn('return;',done.split('if(!destroyed)jobFinished(p,retry);')[0])
        offsets=[done.index(marker) for marker in ordered]
        self.assertEqual(offsets,sorted(offsets))
        self.assertEqual(job.count('jobFinished('),1)
        record=job.split('private static void record(',1)[1].split('static boolean manual(',1)[0]
        self.assertIn('catch(RuntimeException unavailable)',record)
        self.assertIn('if(fail)throw new java.io.IOException(',job)
        self.assertIn('executor.cancel(running.oldest(p.getJobId()))',job)
        self.assertNotIn('executor.cancel(running.ended',job)
        self.assertNotIn('getSharedPreferences',done)
        self.assertIn('catch(RuntimeException unavailable){fail=true;}',job)

    def test_hourly_security_isolated_and_legacy_startup_catchup(self):
        job=(policy.JAVA/'RefreshJob.java').read_text()
        rules=(policy.JAVA/'Rules.java').read_text()
        plan=(policy.JAVA/'RefreshPlan.java').read_text()
        for marker in ('Rules.hasConfiguredSecurityFeed()', 'JobInfo.Builder(SECURITY,n)',
                       '.setPeriodic(SECURITY_PERIOD_MS).setPersisted(true)',
                       'Rules.maintainSigned(this,false,SecurityFeedManifest.Family.SECURITY)'):
            self.assertIn(marker,job)
        self.assertIn('if(only!=null&&only!=family)continue;',rules)
        self.assertIn('RefreshPlan.startupLegacyDue',rules)
        self.assertIn('now-securityLast>=SECURITY_PERIOD_MS',plan)

    def test_signed_maintenance_cold_start_and_legacy_guard(self):
        job=(policy.JAVA/'RefreshJob.java').read_text().split('public boolean onStartJob',1)[1]
        rules=(policy.JAVA/'Rules.java').read_text()
        self.assertLess(job.index('Rules.usesSignedAdvertising(this)'),job.index('getLong("filters",0)'))
        self.assertLess(job.index('if(!signed&&fetchFilters(id,'),job.index('Rules.refresh(this)'))
        self.assertLess(job.index('Rules.refresh(this)'),job.index('Rules.maintainSigned(this,id==MANUAL)'))
        cold=rules.split('private static synchronized RuleRuntime maintenanceRuntime',1)[1].split('\n    }',1)[0]
        self.assertLess(cold.index('if(!experimentalInitialized)load(c);'),cold.index('return runtime;'))
        self.assertIn('return maintenanceRuntime(c).usesSignedAdvertising();',rules)
        self.assertIn('RuleRuntime target=maintenanceRuntime(c);',rules)
        self.assertIn('maintainSigned(c,target,manual,target::downloadConfiguredManifest,',rules)
        load=rules.split('static synchronized void load(Context c)',1)[1].split('\n    }',1)[0]
        self.assertLess(load.index('next.usesSignedAdvertising()'),load.index('if(!signed&&'))
        self.assertIn('build(c,downloaded,signed)',load)
        self.assertIn('signed?new RuleParser.Parsed(new HashSet<>(),new HashSet<>())',rules)
        refresh=rules.split('static void refresh(Context c)',1)[1].split('static synchronized void publishRefresh',1)[0]
        self.assertLess(refresh.index('if(usesSignedAdvertising(c))'),refresh.index('Net.get('))
        publication=rules.split('static synchronized void publishRefresh',1)[1]
        self.assertLess(publication.index('if(next.usesSignedAdvertising())'),publication.index('staged.parse()'))

    def test_lifetime_advertising_counter_is_local_only(self):
        adapter=(policy.JAVA/'LocalAdvertisingCounter.java').read_text()
        core=(policy.JAVA/'AdvertisingCounter.java').read_text()
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        diagnostics=(policy.JAVA/'NetworkDiagnostics.java').read_text()
        app=(policy.JAVA/'PepouzApp.java').read_text()
        self.assertIn('private static final String FILE="advertising_counter"',adapter)
        self.assertIn('private static final String TOTAL="total"',adapter)
        self.assertIn('putString(TOTAL,Long.toString(value)).putString(WEEK,week).commit()',adapter);self.assertEqual(adapter.count('putString('),3)
        self.assertIn('worker.setRemoveOnCancelPolicy(true)',adapter)
        self.assertIn('advertisingCounter=LocalAdvertisingCounter.open(this)',app)
        self.assertIn('NetworkDiagnostics.forTunnel(((PepouzApp)getApplication()).advertisingCounter())',vpn)
        self.assertIn('decision==FilterIndex.Decision.ADVERTISING&&!failed',diagnostics)
        self.assertIn('if(ad&&lifetimeAdvertising!=null)lifetimeAdvertising.record()',diagnostics)
        self.assertIn('if(writing||pending!=null||total<0||total==persisted)return;',core)
        for forbidden in ('Net.', 'openConnection(', 'Log.', 'getPackageName(', 'getInstalled', 'Socket', 'query.name', 'String domain'):
            self.assertNotIn(forbidden,adapter+core)
    def test_signed_distribution_build_gate(self):
        boot=(policy.JAVA/'SignedFeedBootstrap.java').read_text()
        rules=(policy.JAVA/'Rules.java').read_text()
        transport=(policy.JAVA/'SecurityFeedTransport.java').read_text()
        runtime=(policy.JAVA/'RuleRuntime.java').read_text()
        self.assertIn('static final Configuration APPROVED = null;',boot)
        self.assertFalse(list((policy.MAIN/'assets').glob('signed-*')))
        self.assertIn('static final String DIRECTORY = "signed-filters-v1";',boot)
        self.assertIn('if(store.floor()!=0)return;',boot)
        self.assertIn('MessageDigest.isEqual(expected,MessageDigest.getInstance("SHA-256").digest(der))',boot)
        self.assertIn('Independent signing keys required',boot)
        select=rules.split('private static RuleRuntime runtimeForPublication',1)[1].split('private static final String SECURITY_CHOICE',1)[0]
        self.assertLess(select.index('if(SignedFeedBootstrap.configured())return SignedFeedBootstrap.create('),select.index('return ExperimentalFeedBootstrap.create('))
        self.assertNotIn('catch',select)
        for forbidden in ('getSharedPreferences(', 'PrivateKey', 'Log.', 'https://'):
            self.assertNotIn(forbidden,boot)
        self.assertIn('SecurityManifestWire.decode(family, envelope)',transport)
        self.assertIn('SecurityFeedTransport.downloadManifest(family,configured,requested)',runtime)
        self.assertIn('target::downloadConfiguredManifest',rules)

    def test_experimental_security_choice_contract(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        boot = (policy.JAVA/'ExperimentalFeedBootstrap.java').read_text()
        self.assertIn('System::currentTimeMillis,securityRequested(c)', rules)
        self.assertIn('readProtectionChoice(c,SECURITY_CHOICE)', rules)
        self.assertIn('static synchronized void setSecurityRequested', rules)
        self.assertLess(rules.index('saveProtectionPreference(c,SECURITY_CHOICE,Boolean.toString(previous),Boolean.toString(enabled))'), rules.index('runtime.setSecurityEnabled(enabled)'))
        self.assertIn('runtime.initializeSecurityChoice(enabled)', boot)


    def test_security_choice_ui_command(self):
        main=(policy.JAVA/'MainActivity.java').read_text();controller=(policy.JAVA/'SecurityChoiceCommand.java').read_text();rules=(policy.JAVA/'Rules.java').read_text()
        self.assertIn('private static final SecurityChoiceCommand SECURITY_COMMAND', main)
        self.assertIn('value->Rules.setSecurityRequested(app,value)', main)
        self.assertIn('value->Rules.setAdvertisingRequested(app,value)', main)
        self.assertIn('task->new Thread(task,"bp-security-choice").start()', main)
        self.assertIn('if(!usable()||selectedTab!=MainTab.SETTINGS)return;', main)
        self.assertIn('boolean idle=command.busy==null;', main)
        self.assertIn('command.advertisingFailure!=null||idle&&view.advertisingMismatch()', main)
        self.assertIn('command.securityFailure!=null||idle&&view.securityMismatch()', main)
        self.assertNotIn('renewSecurity(', main)
        self.assertIn('stable&&available()&&advertisingRequested!=actual.advertisingEnabled', rules)
        self.assertIn('stable&&available()&&securityRequested!=securityConfigured()', rules)
        self.assertIn('layer==Layer.SECURITY?failure:before.securityFailure',controller)
        self.assertIn('layer==Layer.ADVERTISING?failure:before.advertisingFailure',controller)

    def test_two_layer_presentation(self):
        main=(policy.JAVA/'MainActivity.java').read_text();report=(policy.JAVA/'TestCenterActivity.java').read_text()
        self.assertIn('state.coverage(settled,actualSecurity.loaded,actualSecurity.advertisingActive(),securityCovered,weakened)',main)
        self.assertIn('boolean localSecurity=actualSecurity.protection==SecurityRulePublication.Protection.ACTIVE;',main)
        self.assertIn('boolean remoteSecurity=choiceView.securityRequested&&DnsVpn.protectiveRouteConfigured();',main)
        self.assertIn('case NONE:title=getText(R.string.error_title);description=getText(R.string.experimental_no_filter_detail)',main)
        self.assertIn('!actual.advertisingActive()?"Indisponible."',(policy.JAVA/'Rules.java').read_text())
        self.assertIn('SecurityRulePublication.State rules=choiceView.actual;',report)
        self.assertIn('choiceView.reportText(tunnelState.full())',report)

    def test_retired_security_exceptions_only_restore_protection(self):
        rules=(policy.JAVA/'Rules.java').read_text();vpn=(policy.JAVA/'DnsVpn.java').read_text()
        body=rules.split('static void retireSecurityExceptions(Context c){',1)[1].split('\n    }',1)[0]
        self.assertIn('setSecurityExceptions(c,saved,"")',body)
        self.assertIn('Rules.retireSecurityExceptions(this);Rules.load(this)',vpn)
        for p in policy.JAVA.glob('*.java'):
            if p.name!='Rules.java':self.assertNotIn('setSecurityExceptions(',p.read_text(),p.name)

    def test_advertising_choice_contract(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        boot = (policy.JAVA/'ExperimentalFeedBootstrap.java').read_text()
        main = (policy.JAVA/'MainActivity.java').read_text()
        self.assertIn('securityRequested(c),advertisingRequested(c)', rules)
        self.assertIn('readProtectionChoice(c,ADVERTISING_CHOICE)', rules)
        self.assertIn('static synchronized void setAdvertisingRequested', rules)
        self.assertLess(rules.index('saveProtectionPreference(c,ADVERTISING_CHOICE,Boolean.toString(previous),Boolean.toString(enabled))'),rules.index('runtime.setAdvertisingEnabled(enabled)'))
        self.assertIn('runtime.initializeAdvertisingChoice(advertising)', boot)
        self.assertIn('SECURITY_COMMAND.submit(layer,enabled,value->Rules.setAdvertisingRequested(app,value)',main)
        self.assertIn('settingsAds.setEnabled(idle);settingsThreats.setEnabled(idle);',main)


    def test_prestart_choice_and_refresh_contract(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        main = (policy.JAVA/'MainActivity.java').read_text()
        for layer in ('Security','Advertising'):
            body=rules.split('static synchronized void set'+layer+'Requested',1)[1].split('\n    }',1)[0]
            self.assertNotIn('if(!experimentalInitialized)',body)
            self.assertIn('if(experimentalInitialized)runtime.set'+layer+'Enabled(enabled)',body)
            self.assertIn('confirmed'+layer+'Choice=previous',body)
            self.assertIn('confirmed'+layer+'Choice=enabled',body)
            self.assertIn('saveProtectionPreference(c,',body)
            self.assertLess(body.index('saveProtectionPreference(c,'),body.index('confirmed'+layer+'Choice=enabled'))
        self.assertIn('static synchronized void publishRefresh',rules)
        self.assertIn('publishRefresh(c,staged)',rules)
        self.assertIn('settingsAds.setChecked(view.advertisingRequested)',main)
        self.assertIn('settingsThreats.setChecked(view.securityRequested)',main)


    def test_choice_recovery_proof(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        controller = (policy.JAVA/'SecurityChoiceCommand.java').read_text()
        main = (policy.JAVA/'MainActivity.java').read_text()
        for name in ('load','publishRefresh','setSecurityRequested','setAdvertisingRequested'):
            body=rules.split('static synchronized void '+name+'(',1)[1].split('\n    }',1)[0]
            self.assertEqual(body.count('choiceEpoch++;'),2)
            self.assertIn('}finally{choiceEpoch++;}',body)
            if name in ('load','publishRefresh'):
                self.assertLess(body.index('next.replaceBase('),body.index('publicationCompleted();'))
                self.assertLess(body.index('exceptionRevision.published'),body.index('publicationCompleted();'))
            else:
                self.assertLess(body.index('Choice=enabled;'),body.index('new SecurityChoiceCommand.ApplicationFailure(completedPublication,failure)'))
                self.assertNotIn('publicationCompleted();',body)
        self.assertEqual(rules.count('publicationCompleted();'),2)
        self.assertIn('!saved()||!available||requested!=target||configured!=target||completedPublication<=publication',controller)
        self.assertIn('if(snapshot!=observed||observed.busy!=null)return snapshot;',controller)
        self.assertIn('SECURITY_COMMAND.reconcile(SECURITY_COMMAND.snapshot(),view.available(),',main)

    def test_choice_observation_not_writer_lock(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        body=rules.split('static ChoiceView choiceView(Context c)',1)[1].split('\n    }',1)[0]
        self.assertIn('long epoch=choiceEpoch, publication=completedPublication;',body)
        self.assertIn('boolean stable=(epoch&1L)==0&&epoch==choiceEpoch;',body)
        self.assertIn('stable?publication:-1,stable',body)
        for forbidden in ('synchronized','Net.','publishRefresh','load(c)','commit()'):
            self.assertNotIn(forbidden,body)

    def test_report_and_notification_truthfulness(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        report = (policy.JAVA/'TestCenterActivity.java').read_text()
        vpn = (policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('HomeUiState.resolve(vpnActive,vpnRecovering,tcp,false,dnsOutage)',report)
        self.assertIn('choiceView.reportText(tunnelState.full())',report)
        self.assertIn('actual.homeProtectionText(tunnelReady)',rules)
        self.assertIn('!stable?"non évaluée : modification en cours ou observation transitoire"',rules)
        self.assertIn('if(stable&&available())b.append("Écart cyberprotection',rules)
        self.assertIn('ne prouve pas le passage effectif du trafic',rules)
        self.assertIn('HomeUiState.ACTIVE.coverage(settled,view.actual.loaded,view.actual.advertisingActive()',vpn)
        self.assertIn('view.actual.protection==SecurityRulePublication.Protection.ACTIVE',vpn)
        self.assertIn('case BOTH: message=R.string.ui_filters_active;',vpn)
        self.assertIn('case PARTIAL: message=view.actual.advertisingActive()?R.string.ui_partial_threats:R.string.ui_partial_ads;',vpn)
        self.assertIn('case NONE: message=R.string.experimental_no_filter_title;',vpn)
        self.assertIn('default: message=R.string.ui_filters_checking;',vpn)
        self.assertIn('setSmallIcon(notificationIcon(message))',vpn)
        self.assertIn('setOnlyAlertOnce(true)',vpn)
        self.assertIn('if(lastNotificationMessage==message&&lastNotificationExceptions==exceptions)return;',vpn)
        self.assertIn('if(!active||stopping)return;',vpn)
        self.assertIn('stopForeground(true)',vpn)
        self.assertNotIn('case ACTIVE: message=R.string.brand_notification;',vpn)
        self.assertIn('case DNS_OUTAGE: message=R.string.dns_outage;',vpn)
        self.assertIn('case DEGRADED: message=R.string.tcp_degraded;',vpn)

    def test_experimental_build_isolation(self):
        gradle = (policy.ROOT/'app/build.gradle').read_text()
        ci = (policy.ROOT/'.github/workflows/android.yml').read_text()
        self.assertIn("applicationId 'fr.pepouz.app.experimental'", gradle)
        self.assertIn("providers.gradleProperty('pepouzExperimental').orNull != 'true'", gradle)
        self.assertIn("|| System.getenv('BP_KEYSTORE')", gradle)
        self.assertIn('branches: [codex/experimental-dns-21f23, codex/jalon-1-21f119, codex/jalon-2-recette]', ci)
        self.assertIn("if: github.ref == 'refs/heads/codex/experimental-dns-21f23' || github.ref == 'refs/heads/codex/jalon-1-21f119' || github.ref == 'refs/heads/codex/jalon-2-recette'", ci)
        self.assertIn('if: ${{ false }}', ci)
        self.assertIn('name: Pepouz-test-experimental-dns', ci)
        self.assertIn('bash scripts/test-experimental-feed.sh', ci)
        self.assertEqual({p.name for p in (policy.MAIN/'assets').glob('experimental-*')}, {'experimental-domains.txt','experimental-manifest.txt','experimental-public.der'})


    def test_dns_provider_privacy_notice_matches_build_admission(self):
        main=(policy.JAVA/'MainActivity.java').read_text()
        # One sentence, chosen by the owner, names every service that any build may question.
        self.assertIn('paragraph(page,R.string.data_services)',main)
        import xml.etree.ElementTree as ET
        strings=ET.parse(policy.ROOT/'app/src/main/res/values/strings.xml').getroot()
        values={x.get('name'):x.text for x in strings if x.tag=='string'}
        for provider in ('Cloudflare','CleanBrowsing','Google'):
            self.assertIn(provider,values['data_services']);self.assertIn(provider,values['about_dns_providers'])
        self.assertIn('voit le nom du site',values['data_services']);self.assertIn('chiffrée',values['how_4_text'])

    def test_hybrid_qualification_and_activation_guard(self):
        net=(policy.JAVA/'Net.java').read_text()
        self.assertIn('resolveProfile(q,DnsProfile.STANDARD,new Budget(DNS_TOTAL_MS),Net::exchangeDns)',net)
        self.assertIn('DNS_TOTAL_MS=8000, DNS_ATTEMPT_MS=4000',net)
        self.assertIn('Budget attempt=budget.attempt(DNS_ATTEMPT_MS);',net)
        self.assertIn('ELIGIBLE_FOR_REVIEW || profile!=DnsProfile.PROTECTIVE_CANDIDATE)',net)
        # Four services in the application, all of them named on the privacy page; retired candidates must not come back.
        import re
        self.assertEqual(sorted(re.findall(r'"((?:https|tls)://[^"]+)"',net)),['https://cloudflare-dns.com/dns-query','https://dns.google/dns-query','https://doh.cleanbrowsing.org/doh/security-filter/','https://security.cloudflare-dns.com/dns-query'])
        self.assertIn('return protectiveUpstream(admission,DnsProfile.PROTECTIVE_CANDIDATE,exchange);',net)
        admission=(policy.JAVA/'H4Admission.java').read_text()
        for flag in ('PRIMARY_ANDROID_QUALIFIED','BACKUP_ANDROID_QUALIFIED','ROUTING_QUALIFIED'):
            self.assertRegex(admission,r'(?m)^\s*private static final boolean '+flag+r' = true;[ \t]*$')
        self.assertRegex(admission,r'(?m)^\s*private static final boolean POLICY_QUALIFIED = true;[ \t]*$')
        self.assertRegex(admission,r'(?m)^\s*private static final boolean RELEASE_REVIEWED = false;[ \t]*$')
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net.standardUpstream();',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net.standardUpstream();',admission)
        gradle=(policy.ROOT/'app/build.gradle').read_text()
        self.assertIn("providers.gradleProperty('pepouzVpnRecipe').orNull == 'true'",gradle)
        self.assertIn("buildConfigField 'boolean', 'VPN_RECIPE_ROUTE', 'false'",gradle)
        self.assertIn('if (exceptionsPresent) return q->{throw new java.io.IOException',admission)
        self.assertIn('if(admission!=H4Admission.Outcome.ELIGIBLE_FOR_REVIEW ||',net)
        self.assertIn('if (APPROVED_ROUTE) return tunnelUpstream(securityRequested,exceptionsPresent);',admission)
        self.assertNotIn('evaluateV12(true,false,true,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,true)',admission)
        self.assertIn('Net.DnsProfile.PROTECTIVE_CANDIDATE,Net::exchangeDns);',admission)
        self.assertNotIn('Net.DnsProfile.PROTECTIVE_QUAD9_CANDIDATE',admission)
        self.assertNotIn('Net.DnsProfile.PROTECTIVE_CONTROLD_CANDIDATE',admission)
        self.assertIn('static Resolver.Upstream standardUpstream(){return new Route(DnsProfile.STANDARD,Net::exchangeDns);}',net)
        # Plain DNS exists in one place only, for the closed list of names that do not exist on the Internet.
        # A heavy page must not be cut short: measured on 2026-12-24, 40 addresses out of 48 with 4 workers, 32 places and 2 seconds.
        self.assertIn('WORKERS=8,WAITING=256;private static final long PATIENCE_MS=4000;',(policy.JAVA/'DnsVpn.java').read_text())
        self.assertIn('System.setProperty("http.maxConnections","8");',(policy.JAVA/'PepouzApp.java').read_text())
        senders=[p.name for p in policy.JAVA.glob('*.java') if 'DatagramSocket' in p.read_text()]
        self.assertEqual(senders,['DnsVpn.java'])
        resolver=(policy.JAVA/'Resolver.java').read_text()
        self.assertEqual(resolver.count('own.resolve(q)'),1)
        self.assertIn('if(question!=null&&LocalNames.contains(question.name))return resolveNearby(',resolver)
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertEqual(vpn.count('askOwnNetwork'),2)
        self.assertIn('replacement.nearby(this::askOwnNetwork);',vpn)
        self.assertIn('own.bindSocket(socket)',vpn)
        self.assertIn('if(!H4Admission.routeEnabled((BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled((BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
        self.assertIn('private synchronized void publishResolver(Resolver replacement,int route)',vpn)
        self.assertIn('resolver=replacement;dnsRouteChoice=route;',vpn)
        self.assertIn('publishResolver(replacement,route);',vpn)
        self.assertIn('publishResolver(localResolver,route);',vpn)
        self.assertIn('private synchronized Resolver currentRouteResolver(long token)',vpn)
        self.assertIn('private synchronized void requireCurrentRoute(Resolver r,long token)',vpn)
        resolution=vpn.split('private byte[] resolveDns(',1)[1].split('private void send(',1)[0]
        self.assertLess(resolution.index('r=currentRouteResolver(token);'),resolution.index('DnsPolicy.resolveCurrent('))
        self.assertLess(resolution.index('DnsPolicy.resolveCurrent('),resolution.index('requireCurrentRoute(r,token);'))
        self.assertIn('if(generation!=token||stopping||r==null||dnsRouteChoice!=requestedDnsRoute())throw new IOException',vpn)
        self.assertIn('if(generation!=token||stopping||r!=resolver||dnsRouteChoice!=requestedDnsRoute())throw new IOException',vpn)
        self.assertIn('resolveDns(q,token,stats,NetworkDiagnostics.TCP4)',vpn)
        self.assertIn('resolveDns(q,token,stats,NetworkDiagnostics.TCP6)',vpn)
        self.assertIn('resolveDns(p.query,token,stats,channel,q)',vpn)
        self.assertIn('DnsPolicy.resolveCurrent(query,Rules::current,r,stats,channel,SystemClock::elapsedRealtime,parsed)',resolution)
        self.assertNotIn('resolveDns(q,localResolver',vpn)
        self.assertNotIn('resolveDns(p.query,localResolver',vpn)
        self.assertIn('loop(fd,wakeRead,pool,tcpPool,token,stats,health)',vpn)
        # Preserve the exact tunnel token and its owner-specific wake descriptor.
        self.assertIn('final ParcelFileDescriptor wakeRead=wake==null?null:wake[0];',vpn)
        self.assertIn('readerStop=wake==null?null:wake[1];',vpn)
        self.assertIn('Os.poll(watched,wakeRead==null?500:-1)',vpn)
        self.assertIn('if(generation!=token||Thread.currentThread().isInterrupted()||(wakeRead!=null&&stop.revents!=0))break;',vpn)
        self.assertIn('finally{closeQuietly(wakeRead);',vpn)
        teardown=vpn.split('private void closeTunnel()',1)[1].split('public void onDestroy()',1)[0]
        self.assertIn('unwatchNetwork();',teardown)
        self.assertIn('publishResolver(localResolver,route);watchNetwork();',vpn)
        # The owner of a VPN is given its own tunnel as the default network: measured on 2026-12-25, a default callback never heard of a real change.
        watch=vpn.split('private void watchNetwork()',1)[1].split('private byte[] askOwnNetwork',1)[0]
        self.assertIn('connectivity.registerNetworkCallback(new android.net.NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),callback,MAIN)',watch)
        self.assertNotIn('registerDefaultNetworkCallback',watch)
        self.assertNotIn('removeCapability',watch)
        self.assertLess(teardown.index('generation++'),teardown.index('closeQuietly(readerStop)'))
        self.assertLess(teardown.index('closeQuietly(readerStop)'),teardown.index('tun.close()'))
        for p in policy.JAVA.rglob('*.java'):
            if p.name not in ('Net.java','H4Admission.java'):
                self.assertNotIn('protectiveUpstream(',p.read_text(),p.name)
        for p in policy.JAVA.rglob('*.java'):
            body=p.read_text()
            self.assertNotIn('DnsProviderQualification',body,p.name)
            if p.name!='Net.java':
                self.assertNotIn('probeEndpoint(',body,p.name)
                self.assertNotIn('PROTECTIVE_CONTROLD_CANDIDATE',body,p.name)
                if p.name!='H4Admission.java':
                    self.assertNotIn('PROTECTIVE_CANDIDATE',body,p.name)
                    self.assertNotIn('PROTECTIVE_QUAD9_CANDIDATE',body,p.name)
            if p.name!='DomainHeuristics.java':
                self.assertNotIn('DomainHeuristics',body,p.name)
        probe=(policy.ROOT/'tests/DnsProviderQualification.java').read_text()
        self.assertIn('"--consent-public-tests".equals(args[0])',probe)
        self.assertIn('"example.com","malware.testcategory.com","test.joindns4.eu"',probe)
        self.assertNotIn('getMessage()',probe)

    def test_crash_report_candidate_is_not_activated(self):
        # PO 2026-12-07: retired code is host-only, never packaged or wired.
        retired = Path(__file__).resolve().parents[1] / 'tests' / 'retired-crash'
        for p in policy.JAVA.rglob('*.java'):
            for symbol in ('CrashReports','LocalCrashReportStore','CrashReportTransport','CrashExitWindow','CrashRecovery','AndroidCrashHistory','CrashMaintenance','CRASH_MAINTENANCE','getHistoricalProcessExitReasons'):
                self.assertNotIn(symbol,p.read_text(),p.name)
        self.assertNotIn('retired-crash', (Path(__file__).resolve().parents[1] / 'app' / 'build.gradle').read_text())
        maintenance=(retired/'CrashMaintenance.java').read_text()
        self.assertLess(maintenance.index('owner == null || !owner.sessionEnabled()'),maintenance.index('owner.maintain(wallNow)'))
        adapter=(retired/'AndroidCrashHistory.java').read_text()
        for forbidden in ('getTraceInputStream(', 'getDescription(', 'openConnection(', 'https://'):
            self.assertNotIn(forbidden,adapter)
        recovery_file=(retired/'CrashRecoveryFile.java').read_text()
        for forbidden in ('import android.', 'getTraceInputStream(', 'getDescription(', 'openConnection(', 'https://', 'Log.', 'getStackTrace(', 'getMessage(', 'CrashReports', 'LocalCrashReportStore', 'CrashReportTransport', 'CrashExitWindow'):
            self.assertNotIn(forbidden,recovery_file)
        for marker in ('implements CrashRecovery.Store', 'StandardCopyOption.ATOMIC_MOVE', 'stream.getFD().sync()', 'dir.force(true)', 'MessageDigest.isEqual', 'LinkOption.NOFOLLOW_LINKS'):
            self.assertIn(marker,recovery_file)
        recovery=(retired/'CrashRecovery.java').read_text()
        for forbidden in ('import android.', 'getTraceInputStream(', 'getDescription(', 'openConnection(', 'https://'):
            self.assertNotIn(forbidden,recovery)
        window=(retired/'CrashExitWindow.java').read_text()
        for forbidden in ('import android.', 'getTraceInputStream(', 'getDescription(', 'getHistoricalProcessExitReasons(', 'openConnection(', 'https://'):
            self.assertNotIn(forbidden,window)
        controller=(retired/'CrashReports.java').read_text()
        storage=(retired/'LocalCrashReportStore.java').read_text()
        for forbidden in ('getStackTrace(', 'getMessage(', 'printStackTrace(', 'getDefaultUncaughtExceptionHandler(', 'setDefaultUncaughtExceptionHandler(', 'openConnection(', 'https://', 'Log.', 'android.provider.Settings', 'getDeviceId('):
            self.assertNotIn(forbidden,controller+storage)
        self.assertIn('if (enabled && (transport == null || fault)) return false;',controller)
        self.assertIn('store.commit(State.on());\n            if (!s.fresh(now, versionCode))',controller)
        self.assertIn('.putString(KEY, encode(state)).commit()',storage)
        self.assertNotIn('.apply()',storage)
        transport=(retired/'CrashReportTransport.java').read_text()
        self.assertNotIn('https://',transport)
        self.assertNotIn('getInputStream(',transport)
        self.assertNotIn('getErrorStream(',transport)
        self.assertIn('setInstanceFollowRedirects(false)',transport)
        self.assertIn('getResponseCode()!=204',transport)

if __name__ == '__main__':
    unittest.main(verbosity=2)
