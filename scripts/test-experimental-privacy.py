#!/usr/bin/env python3
"""Candidate-only source policy. Historical production tests remain unchanged."""
import importlib.util
import unittest
from pathlib import Path
spec = importlib.util.spec_from_file_location('production_privacy', Path(__file__).with_name('test-android-privacy.py'))
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

class ExperimentalPrivacy(policy.PrivacyPolicy):
    allow_boot = True
    center_in_main = False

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
        self.assertLess(boot.index('if(!boot&&!wake)return;'),boot.index('RefreshJob.schedule(context)'))
        self.assertLess(boot.index('if(!AutoStart.canResume(context))return;'),boot.index('context.startForegroundService('))
        self.assertIn('setAction(DnsVpn.BOOT_RESUME)',boot)
        self.assertIn('getBoolean(KEY,false)',pref)
        self.assertIn('requested(context) && VpnService.prepare(context)==null',pref)
        self.assertIn('inProcess=false;',pref)
        self.assertIn('putBoolean(KEY,enabled)',pref)
        self.assertIn('.putString(PAUSE,Long.toString(wallDeadline)).commit()',pref)
        self.assertIn('if(!AutoStart.canResume(this))',vpn)
        self.assertIn('return applyChoice();',vpn)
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
        self.assertIn('AutoStart.pause(this)',main)
        self.assertIn('SystemClock.elapsedRealtime()',pref)
        self.assertIn('Math.min(PAUSE_MS,wall-current)',pref)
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
        self.assertNotIn('.addAction(',vpn.split('private Notification tunnelNotification',1)[1].split('private void tcpReady',1)[0])
        for forbidden in ('startActivity(', 'Net.', 'openConnection(', 'new Thread', 'requestPermissions('):
            self.assertNotIn(forbidden,boot)

    def test_automatic_refresh_plan_and_network_constraints(self):
        job=(policy.JAVA/'RefreshJob.java').read_text()
        plan=(policy.JAVA/'RefreshPlan.java').read_text()
        main=(policy.JAVA/'MainActivity.java').read_text()
        for marker in ('JobInfo.Builder(FILTER,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)',
                '.setPeriodic(FILTER_PERIOD_MS).setPersisted(true)',
                'JobInfo.Builder(APK,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)',
                '.setPeriodic(APK_PERIOD_MS).setPersisted(true)',
                'JobInfo.Builder(FILTER_NOW,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)',
                'Rules.needsInitialFilterCheck(c)','j.getPendingJob(job.getId())!=null||j.schedule(job)==JobScheduler.RESULT_SUCCESS',
                'if(!signed&&fetchFilters(id,','if(checksApp(id))','if(!known(id))return false;',
                'jobFinished(p,true)'):
            self.assertIn(marker,job)
        self.assertIn('return job==APK||job==MANUAL;',plan)
        self.assertIn('if(job!=FILTER&&job!=FILTER_NOW)return false;',plan)
        self.assertIn('now<lastSuccess',plan)
        self.assertIn('RefreshJob.schedule(this)',main)
        self.assertEqual(main.count('RefreshJob.manual(this)'),1) # user action in Advanced only
        self.assertNotIn('initial_refresh',main)
        self.assertNotIn('renewSecurity(',job) # no approved online specialized endpoint yet

    def test_signed_maintenance_cold_start_and_legacy_guard(self):
        job=(policy.JAVA/'RefreshJob.java').read_text().split('public boolean onStartJob',1)[1]
        rules=(policy.JAVA/'Rules.java').read_text()
        self.assertLess(job.index('Rules.usesSignedAdvertising(this)'),job.index('getLong("filters",0)'))
        self.assertLess(job.index('if(!signed&&fetchFilters(id,'),job.index('Rules.refresh(this)'))
        self.assertLess(job.index('Rules.refresh(this)'),job.index('Rules.maintainSigned(this,'))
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
        app=(policy.JAVA/'PepouzeApp.java').read_text()
        self.assertIn('private static final String FILE="advertising_counter"',adapter)
        self.assertIn('private static final String TOTAL="total"',adapter)
        self.assertIn('putString(TOTAL,Long.toString(value)).commit()',adapter)
        self.assertIn('worker.setRemoveOnCancelPolicy(true)',adapter)
        self.assertIn('advertisingCounter=LocalAdvertisingCounter.open(this)',app)
        self.assertIn('NetworkDiagnostics.forTunnel(((PepouzeApp)getApplication()).advertisingCounter())',vpn)
        self.assertIn('decision==FilterIndex.Decision.ADVERTISING&&!failed',diagnostics)
        self.assertIn('if(ad&&lifetimeAdvertising!=null)lifetimeAdvertising.record()',diagnostics)
        self.assertIn('if(writing||pending!=null||total<0||total==persisted)return;',core)
        for forbidden in ('Net.', 'openConnection(', 'Log.', 'getPackageName(', 'getInstalled', 'Socket', 'query.name', 'String domain'):
            self.assertNotIn(forbidden,adapter+core)
    def test_security_rules_production_guard_and_shared_generation(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        vpn = (policy.JAVA/'DnsVpn.java').read_text()
        audit = (policy.JAVA/'TestCenterActivity.java').read_text()
        bootstrap = (policy.JAVA/'ExperimentalFeedBootstrap.java').read_text()
        self.assertIn('private static volatile RuleRuntime runtime=new RuleRuntime();', rules)
        self.assertEqual(rules.count('new RuleRuntime('), 1)
        self.assertEqual(rules.count('ExperimentalFeedBootstrap.create('), 1)
        self.assertEqual(rules.count('runtime.replaceBase('), 0)
        self.assertEqual(rules.count('next.replaceBase('), 2)
        self.assertEqual(rules.count('RuleRuntime next=runtimeForPublication(c);'), 2)
        self.assertEqual(rules.count('runtime=next;experimentalInitialized=true;'), 2)
        self.assertLess(rules.index('next.replaceBase('), rules.index('runtime=next;'))
        self.assertIn('return runtime.current();', rules)
        self.assertIn('()->Rules.current().generation()', vpn)
        self.assertIn('DnsPolicy.resolveCurrent(query,Rules::current', vpn)
        self.assertNotIn('Rules.snapshot', vpn+audit)
        self.assertIn('actual.protectionText()', rules)
        self.assertIn('choiceView.reportText(tunnelState.full())', audit)
        self.assertIn('policy::current', (policy.JAVA/'SelfTest.java').read_text())
        self.assertIn('https://experimental.invalid/feed', bootstrap)
        self.assertIn('if(!ENDPOINT.equals(url))', bootstrap)
        self.assertIn('if(store.floor()==0)', bootstrap)
        for forbidden in ('Net.get(', 'openConnection(', 'PrivateKey', 'Log.'):
            self.assertNotIn(forbidden, bootstrap)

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
        main = (policy.JAVA/'MainActivity.java').read_text()
        self.assertIn('private static final SecurityChoiceCommand SECURITY_COMMAND', main)
        self.assertIn('value->Rules.setSecurityRequested(app,value)', main)
        self.assertIn('task->new Thread(task,"bp-security-choice").start()', main)
        self.assertIn('securityEnable.setEnabled(enabled);securityDisable.setEnabled(enabled)', main)
        self.assertIn('renderSecurityChoice(choiceView)', main)
        self.assertIn('renderSecurityChoice(Rules.choiceView(this))',main)
        self.assertIn('command.busy==null', main)
        self.assertIn('selectedTab!=MainTab.PROTECTION||isFinishing()||isDestroyed()', main)
        self.assertNotIn('renewSecurity(', main)

    def test_advertising_choice_contract(self):
        rules = (policy.JAVA/'Rules.java').read_text()
        boot = (policy.JAVA/'ExperimentalFeedBootstrap.java').read_text()
        main = (policy.JAVA/'MainActivity.java').read_text()
        self.assertIn('securityRequested(c),advertisingRequested(c)', rules)
        self.assertIn('readProtectionChoice(c,ADVERTISING_CHOICE)', rules)
        self.assertIn('static synchronized void setAdvertisingRequested', rules)
        self.assertLess(rules.index('saveProtectionPreference(c,ADVERTISING_CHOICE,Boolean.toString(previous),Boolean.toString(enabled))'),rules.index('runtime.setAdvertisingEnabled(enabled)'))
        self.assertIn('runtime.initializeAdvertisingChoice(advertising)', boot)
        self.assertIn('SECURITY_COMMAND.submit(SecurityChoiceCommand.Layer.ADVERTISING,enabled,value->Rules.setAdvertisingRequested(app,value)',main)
        self.assertIn('advertisingEnable.setEnabled(enabled);advertisingDisable.setEnabled(enabled)',main)
        self.assertIn('actualSecurity.advertisingEnabled',main)
        self.assertIn('R.string.experimental_no_filter_title',main)

    def test_two_layer_presentation(self):
        main = (policy.JAVA/'MainActivity.java').read_text()
        report = (policy.JAVA/'TestCenterActivity.java').read_text()
        self.assertIn('state.coverage(settled,actualSecurity.loaded,actualSecurity.advertisingActive(),',main)
        self.assertIn('actualSecurity.protection==SecurityRulePublication.Protection.ACTIVE)',main)
        self.assertIn('boolean settled=choiceView.stable&&!choiceView.securityMismatch()&&!choiceView.advertisingMismatch()',main)
        self.assertIn('switch(state.displayTone(coverage))',main)
        self.assertIn('case NONE:title=R.string.experimental_no_filter_title',main)
        self.assertIn('case PARTIAL:title=R.string.ui_filters_partial',main)
        self.assertIn('actualSecurity.homeProtectionText(full&&choiceView.stable&&!securityPending&&!securityWriteFailed&&!securityBusy)',main)
        self.assertIn('setIfChanged(advertisingStatus,advertisingMessage)',main)
        self.assertIn('setIfChanged(homeAdvertisingStatus,advertisingMessage)',main)
        self.assertIn('!actualSecurity.advertisingActive()?R.string.ui_advertising_unavailable',main)
        self.assertIn('!actual.advertisingActive()?"Indisponible."',(policy.JAVA/'Rules.java').read_text())
        self.assertIn('!actual.loaded?"non chargé":actual.advertisingProtection.description()',(policy.JAVA/'Rules.java').read_text())
        self.assertIn('SecurityRulePublication.State rules=choiceView.actual;',report)
        self.assertIn('choiceView.reportText(tunnelState.full())',report)
        self.assertIn('VPN actif — consultez les filtres', (policy.MAIN/'res/values/strings.xml').read_text())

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
        self.assertIn('boolean enabled=command.busy==null;',main)
        self.assertIn('view.advertisingRequested?R.string.experimental_advertising_saved_on',main)
        self.assertIn('view.securityRequested?R.string.experimental_security_saved_on',main)

    def test_independent_choice_errors(self):
        main = (policy.JAVA/'MainActivity.java').read_text()
        self.assertIn('SECURITY_COMMAND.submit(SecurityChoiceCommand.Layer.SECURITY,enabled', main)
        rules = (policy.JAVA/'Rules.java').read_text()
        controller = (policy.JAVA/'SecurityChoiceCommand.java').read_text()
        self.assertIn('appendChoiceFailure(message,command.securityFailure', main)
        self.assertIn('appendChoiceFailure(message,command.advertisingFailure', main)
        self.assertIn('if(view.advertisingMismatch())appendChoiceMessage', main)
        self.assertIn('if(view.securityMismatch())appendChoiceMessage', main)
        self.assertIn('stable&&available()&&advertisingRequested!=actual.advertisingEnabled', rules)
        self.assertIn('stable&&available()&&securityRequested!=securityConfigured()', rules)
        self.assertIn('actual.protection!=SecurityRulePublication.Protection.DISABLED',rules)
        self.assertIn('if(available&&command.busy==null)', main)
        self.assertIn('layer==Layer.SECURITY?failure:before.securityFailure',controller)
        self.assertIn('layer==Layer.ADVERTISING?failure:before.advertisingFailure',controller)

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
        self.assertIn('SECURITY_COMMAND.reconcile(SECURITY_COMMAND.snapshot(),available,',main)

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
        self.assertIn('case PARTIAL: message=R.string.ui_filters_partial;',vpn)
        self.assertIn('case NONE: message=R.string.experimental_no_filter_title;',vpn)
        self.assertIn('default: message=R.string.ui_filters_checking;',vpn)
        self.assertIn('setSmallIcon(notificationIcon(message))',vpn)
        self.assertIn('setOnlyAlertOnce(true)',vpn)
        self.assertIn('if(lastNotificationMessage==message)return;',vpn)
        self.assertIn('if(!active||stopping)return;',vpn)
        self.assertIn('stopForeground(true)',vpn)
        self.assertNotIn('case ACTIVE: message=R.string.brand_notification;',vpn)
        self.assertIn('case DNS_OUTAGE: message=R.string.dns_outage;',vpn)
        self.assertIn('case DEGRADED: message=R.string.tcp_degraded;',vpn)
        self.assertIn('VPN actif — consultez les filtres',(policy.MAIN/'res/values/strings.xml').read_text())

    def test_experimental_build_isolation(self):
        gradle = (policy.ROOT/'app/build.gradle').read_text()
        ci = (policy.ROOT/'.github/workflows/android.yml').read_text()
        self.assertIn("applicationId 'fr.bloquepub.app.experimental'", gradle)
        self.assertIn("providers.gradleProperty('pepouzExperimental').orNull != 'true'", gradle)
        self.assertIn("|| System.getenv('BP_KEYSTORE')", gradle)
        self.assertIn('branches: [codex/experimental-dns-21f23, codex/jalon-1-21f119, codex/jalon-2-recette]', ci)
        self.assertIn("if: github.ref == 'refs/heads/codex/experimental-dns-21f23' || github.ref == 'refs/heads/codex/jalon-1-21f119' || github.ref == 'refs/heads/codex/jalon-2-recette'", ci)
        self.assertIn('if: ${{ false }}', ci)
        self.assertIn('name: Pepouze-test-experimental-dns', ci)
        self.assertIn('bash scripts/test-experimental-feed.sh', ci)
        self.assertEqual({p.name for p in (policy.MAIN/'assets').glob('experimental-*')}, {'experimental-domains.txt','experimental-manifest.txt','experimental-public.der'})

    def test_security_exception_persistence_is_separate_and_local(self):
        rules=(policy.JAVA/'Rules.java').read_text()
        main=(policy.JAVA/'MainActivity.java').read_text()
        body=rules.split('static synchronized void setSecurityExceptions(',1)[1].split('private static final class Prepared',1)[0]
        self.assertIn('SECURITY_EXCEPTIONS="security_exceptions"',rules)
        self.assertIn('saveProtectionPreference(c,SECURITY_EXCEPTIONS,previous,raw)',body)
        self.assertIn('confirmedSecurityExceptions=previous',body)
        self.assertIn('if(!previous.equals(expected))',body)
        self.assertIn('confirmedSecurityExceptions=raw;securityExceptionsWriteFailed=false;securityExceptionsPending=true;',body)
        self.assertEqual(rules.count('merged.rules.allow,merged.securityAllow,'),2)
        self.assertIn('securityExceptionSet(securityExceptionsRequested(c))',rules)
        self.assertNotIn('Net.',body)
        self.assertNotIn('securityExceptionsRequested',rules.split('String reportText(',1)[1].split('static ChoiceView choiceView',1)[0])
        draft=main.split('private void openSecurityExceptions()',1)[1].split('private void exceptions()',1)[0]
        for forbidden in ('Bundle','Log.','Net.','Clipboard'):
            self.assertNotIn(forbidden,draft)

    def test_dns_provider_privacy_notice_matches_build_admission(self):
        main=(policy.JAVA/'MainActivity.java').read_text()
        self.assertIn('protectionHelp(options,H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE)',main)
        self.assertIn('?R.string.ui_dns_privacy_protective:R.string.ui_dns_privacy_standard)',main)
        import xml.etree.ElementTree as ET
        strings=ET.parse(policy.ROOT/'app/src/main/res/values/strings.xml').getroot()
        values={x.get('name'):x.text for x in strings if x.tag=='string'}
        for key,providers in (('ui_dns_privacy_standard',('Cloudflare','Google')),
                              ('ui_dns_privacy_protective',('Cloudflare Security','CleanBrowsing Security','Google'))):
            for provider in providers:
                self.assertIn(provider,values[key])
            self.assertIn('chiffrée',values[key])
            self.assertIn('confidentialité',values[key])

    def test_hybrid_qualification_and_activation_guard(self):
        net=(policy.JAVA/'Net.java').read_text()
        self.assertIn('resolveProfile(q,DnsProfile.STANDARD,new Budget(DNS_TOTAL_MS),Net::exchangeDns)',net)
        self.assertIn('DNS_TOTAL_MS=8000, DNS_ATTEMPT_MS=4000',net)
        self.assertIn('Budget attempt=budget.attempt(DNS_ATTEMPT_MS);',net)
        self.assertIn('profile!=DnsProfile.PROTECTIVE_CANDIDATE && profile!=DnsProfile.PROTECTIVE_QUAD9_CANDIDATE',net)
        self.assertIn('PROTECTIVE_QUAD9_CANDIDATE("https://security.cloudflare-dns.com/dns-query","tls://dns.quad9.net:853")',net)
        self.assertIn('return protectiveUpstream(admission,DnsProfile.PROTECTIVE_CANDIDATE,exchange);',net)
        admission=(policy.JAVA/'H4Admission.java').read_text()
        for flag in ('PRIMARY_ANDROID_QUALIFIED','BACKUP_ANDROID_QUALIFIED','QUAD9_ANDROID_QUALIFIED','ROUTING_QUALIFIED'):
            self.assertRegex(admission,r'(?m)^\s*private static final boolean '+flag+r' = true;\s*
        self.assertRegex(admission,r'(?m)^\s*private static final boolean POLICY_QUALIFIED = true;\s*
        self.assertRegex(admission,r'(?m)^\s*private static final boolean RELEASE_REVIEWED = false;\s*
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('private static final boolean POLICY_QUALIFIED = true;',admission)
        self.assertIn('private static final boolean RELEASE_REVIEWED = false;',admission)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('private static final boolean RELEASE_REVIEWED = false;',admission)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('private static final boolean POLICY_QUALIFIED = true;',admission)
        self.assertIn('private static final boolean RELEASE_REVIEWED = false;',admission)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('private static final boolean POLICY_QUALIFIED = true;',admission)
        self.assertIn('private static final boolean RELEASE_REVIEWED = false;',admission)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('private static final boolean RELEASE_REVIEWED = false;',admission)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
)
        self.assertIn('private static final boolean POLICY_QUALIFIED = true;',admission)
        self.assertIn('private static final boolean RELEASE_REVIEWED = false;',admission)
        self.assertIn('POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;',admission)
        self.assertIn('static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',admission)
        self.assertIn('evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED)',admission)
        self.assertNotIn('evaluateV12(true,false,true,true,true,true)',admission)
        self.assertIn('if (!APPROVED_ROUTE || !securityRequested) return Net::resolve;',admission)
        self.assertIn('return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);',admission)
        self.assertIn('if (!routeEnabled(debugRecipe) || !securityRequested) return Net::resolve;',admission)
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
        vpn=(policy.JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(!H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE))return 0;',vpn)
        self.assertIn('if(H4Admission.routeEnabled(BuildConfig.DEBUG && BuildConfig.VPN_RECIPE_ROUTE) && dnsRouteChoice!=requestedDnsRoute())',vpn)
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
        self.assertIn('resolveDns(p.query,token,stats,channel)',vpn)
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

    def test_update_metadata_and_cache_contract(self):
        s=(policy.JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_update_channel_and_notification_guard(self):
        s=(policy.JAVA/'Updates.java').read_text()
        self.assertLess(s.index('if (!UpdatePolicy.eligible(c.getPackageName(), installed))'),s.index('Net.get(API,'))
        cache=s.split('if (pendingValid && r.same(pending))',1)[1].split('File tmp =',1)[0]
        self.assertNotIn('Notifications.update(',cache)
        self.assertIn('if (!pendingValid) invalidate(c);',cache)
        invalid=s.split('private static void invalidate',1)[1].split('static void cleanup',1)[0]
        self.assertIn('revoke(c, ApkProvider.uri(old))',invalid)
        self.assertLess(invalid.index('remove(receipt(c))'),invalid.index('revoke(c, ApkProvider.uri(old))'))
        self.assertIn('c.revokeUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION)',invalid)
        self.assertIn('Notifications.clearUpdate(c);',invalid)
        self.assertEqual(s.count('Notifications.update(c);'),1)
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'))
        self.assertLess(s.index('UpdatePolicy.checkPending(valid(c, apk(c), pending) ? pending : null, r);'),s.index('tmp.renameTo(apk(c))'))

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
