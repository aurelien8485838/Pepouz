#!/usr/bin/env python3
"""Static source-policy checks, not UI instrumentation or a TalkBack certification."""
import csv
import collections
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'app/src/main'
JAVA = MAIN / 'java/fr/bloquepub/app'
RES = MAIN / 'res'

def source(name):
    return (JAVA / (name + '.java')).read_text()

def contrast(a, b):
    def lum(s):
        rgb = [int(s[i:i+2],16)/255 for i in (1,3,5)]
        return sum(w*(c/12.92 if c <= .04045 else ((c+.055)/1.055)**2.4) for w,c in zip((.2126,.7152,.0722),rgb))
    low, high = sorted((lum(a), lum(b)))
    return (high+.05)/(low+.05)

class UiPolicy(unittest.TestCase):
    def test_j3_diagnostic_summary_does_not_render_full_report(self):
        s=source('TestCenterActivity')
        self.assertIn('result=text(l,"",14)',s)
        self.assertNotIn('result.setText(automatic)',s)
        self.assertNotIn('result.setTextIsSelectable(true)',s)
        self.assertIn('private void renderCampaignSummary()',s)
        self.assertIn('content.setText(output.preview)',s)
        self.assertIn('AuditExport.prepare(action,text,structured)',s)

    def test_official_application_identity(self):
        strings=ET.parse(RES/'values/strings.xml').getroot()
        about=strings.find("string[@name='about_developer']").text
        for expected in ('Le Dépanneur Numérique','www.ledepanneurnumerique.fr','pepouz.app@gmail.com','Tous droits réservés','Utilisation commerciale'):
            self.assertIn(expected,about)
        self.assertIn('SUPPORT_EMAIL="pepouz.app@gmail.com"',source('MainActivity'))
        self.assertNotIn('contact@ledepanneurnumerique.fr',about+source('MainActivity'))
        self.assertIn('R.string.about_rights_scope',source('MainActivity'))
        self.assertIn('licences respectives',strings.find("string[@name='about_rights_scope']").text)

    def test_permission_scan_admission_and_cancel(self):
        s=source('SecurityDiagnosticActivity')
        scan=s.split('private void visiblePermissions()',1)[1].split('private void exportSecurityReport',1)[0]
        for marker in ('if(!PERMISSIONS_SCAN.acquire())', 'finally{PERMISSIONS_SCAN.release();}', 'permissionsWorker=null;PERMISSIONS_SCAN.release();', 'R.string.ui_security_scan_busy', 'R.string.ui_security_scan_failed', 'request!=permissionsRequest'):
            self.assertIn(marker,scan)
        self.assertGreaterEqual(scan.count('if(Thread.currentThread().isInterrupted())return;'),3)
        self.assertIn('permissionsWorker.interrupt();permissionsWorker=null;',s)
        self.assertIn('securityResumed=false;invalidateSecurityDelivery();super.onPause();',s)

    def test_security_empty_partial_and_export_feedback(self):
        s=source('SecurityDiagnosticActivity')
        for marker in ('rows.isEmpty()?getString(partial?R.string.ui_security_apps_unavailable:R.string.ui_security_apps_empty)', 'R.plurals.ui_security_apps_count', 'R.string.ui_security_apps_partial', 'app.getString(R.string.ui_security_report_failed)', 'R.string.ui_security_report_lost'):
            self.assertIn(marker,s)
        root=ET.parse(RES/'values/strings.xml').getroot()
        self.assertIn('incomplet',root.find("string[@name='ui_security_report_failed']").text)
        self.assertEqual({x.attrib['quantity'] for x in root.find("plurals[@name='ui_security_apps_count']")},{'one','many','other'})
    def test_lint_21a2_text_resources_and_retirement(self):
        root=ET.parse(RES/'values/strings.xml').getroot()
        plurals={x.get('quantity'):x.text for x in root.find("plurals[@name='ui_security_apps_count']")}
        self.assertEqual(plurals['one'],'%d application examinée.')
        self.assertEqual(plurals['many'],plurals['other'])
        self.assertEqual(plurals['other'],'%d applications examinées.')
        self.assertEqual(root.find("string[@name='ui_audit_reference_need_test']").text,'Terminez un test complet.')
        self.assertNotIn('comparisonStatus.setText(R.string.ui_audit_reference_need_test)',source('TestCenterActivity'))
        retired={x.get('name'):x.text for x in ET.parse(ROOT/'docs/codex/RETIRED-UI-21A2.xml').getroot()}
        self.assertEqual(set(retired),{'brand_description','ui_settings','ui_exclusions_help'})
        for name in retired:
            self.assertIsNone(root.find(f"string[@name='{name}']"))
        for p in MAIN.rglob('*'):
            if p.is_file() and p.suffix in ('.java','.xml'):
                for name in retired:
                    self.assertNotRegex(p.read_text(),r'(?:@string/|R\.string\.)'+name+r'\b')
                for name in ('warning_ink','warning_fill','info_fill','error_fill'):
                    self.assertNotRegex(p.read_text(),r'(?:@color/|R\.color\.)pepouze_status_'+name+r'\b')

    def test_security_worker_failure_guard_and_notification_expansion(self):
        s=source('SecurityDiagnosticActivity').split('protected final void cyberSelfTest(',1)[1].split('protected final void invalidateSecurityDelivery',1)[0]
        for marker in ('catch(RuntimeException e)', 'request!=permissionsRequest||!idle.getAsBoolean()', 'R.string.ui_security_test_failed', 'finally{slot.release();}'):
            self.assertIn(marker,s)
        self.assertLess(s.index('finally{slot.release();}'),s.index('runOnUiThread('))
        self.assertIn('new Notification.BigTextStyle().bigText(c.getString(R.string.notification_update_ready))',source('Notifications'))

    def test_audit_progress_uses_real_phases_and_start_feedback(self):
        s=source('TestCenterActivity')
        self.assertIn('campaignProgress.setMax(8)',s)
        self.assertIn('campaignProgress.setProgress(number-1)',s)
        self.assertIn('running&&!cancelling',s)
        self.assertIn('setRunning(true);campaignStatus.setText(R.string.ui_audit_starting)',s)
        self.assertEqual([s.count(f'phase({i},') for i in range(1,9)],[1]*8)

    def test_audit_disabled_exports_explain_reason(self):
        s=source('TestCenterActivity')
        self.assertIn('reportAvailability.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)',s)
        state=s.split('private void updateReportButtons()',1)[1].split('}',1)[0]
        for marker in ('!running&&!preparingReport&&pendingExport==null&&completedReport!=null','reportAvailability.setVisibility(enabled?View.GONE:View.VISIBLE)','running?R.string.ui_audit_wait_tests','preparingReport?R.string.ui_audit_wait_preparation:pendingExport!=null?R.string.ui_audit_wait_destination:R.string.ui_audit_no_tests'):
            self.assertIn(marker,state)

    def test_system_theme_is_shared_and_local_override_is_explicit(self):
        base=source('SecurityDiagnosticActivity')
        main=source('MainActivity')
        for name in ('MainActivity','TestCenterActivity'):
            self.assertIn('extends SecurityDiagnosticActivity',source(name))
        self.assertIn('AppearancePreferences.read(base)',base)
        self.assertIn('base.createConfigurationContext(config)',base)
        self.assertIn('AppearancePreferences.write(this,next);recreate()',main)
        for forbidden in ('applyOverrideConfiguration(', 'setApplicationNightMode(', 'setNightMode('):
            self.assertNotIn(forbidden,base+main+source('TestCenterActivity'))

    def test_portrait_preference_without_disabling_configuration_recreation(self):
        ns='{http://schemas.android.com/apk/res/android}'
        activities=ET.parse(MAIN/'AndroidManifest.xml').getroot().find('application').findall('activity')
        for activity in activities:
            self.assertEqual(activity.get(ns+'screenOrientation'),'portrait')
            self.assertIsNone(activity.get(ns+'configChanges'))
        main=source('MainActivity')
        self.assertIn('out.putString("main_tab",selectedTab.name())',main)
        self.assertIn('MainTab.restore(b==null?null:b.getString("main_tab"))',main)
        self.assertIn('if(restore!=null&&selectedTab==MainTab.SETTINGS',main)
        self.assertIn('restore.matches(saved,Rules.currentExceptionEdit())',main)

    def test_native_dialog_theme_in_all_activity_variants(self):
        expected = {'android:alertDialogTheme':'@style/PepouzDialogTheme',
                    'android:colorControlNormal':'@color/pepouze_outline',
                    'android:colorControlActivated':'@color/pepouze_primary',
                    'android:colorError':'@color/pepouze_error',
                    'android:colorBackgroundFloating':'@color/pepouze_surface',
                    'android:textColorHint':'@color/pepouze_onsurfacevariant'}
        for folder in ('values','values-v27','values-night','values-night-v27'):
            base=ET.parse(RES/folder/'styles.xml').getroot().find("style[@name='PepouzeBase']")
            items={i.get('name'):i.text for i in base.findall('item')}
            for k,v in expected.items(): self.assertEqual(items[k],v,(folder,k))
        for folder in ('values-v35','values-night-v35'):
            self.assertEqual(ET.parse(RES/folder/'styles.xml').getroot().find("style[@name='AppTheme']").get('parent'),'PepouzeBase')

    def test_dialog_actions_keep_native_layout_and_palette(self):
        for folder,material in (('values','Material.Light'),('values-night','Material')):
            root=ET.parse(RES/folder/'pepouz_dialogs.xml').getroot()
            theme=root.find("style[@name='PepouzDialogTheme']")
            self.assertEqual(theme.get('parent'),'@android:style/Theme.'+material+'.Dialog.Alert')
            items={i.get('name'):i.text for i in theme.findall('item')}
            self.assertEqual(items['android:colorBackgroundFloating'],'@color/pepouze_surface')
            self.assertEqual(items['android:textColorPrimary'],'@color/pepouze_onsurface')
            self.assertEqual(items['android:textColorSecondary'],'@color/pepouze_onsurfacevariant')
            for role in ('','Positive','Negative','Neutral'):
                self.assertEqual(items['android:buttonBar'+role+'ButtonStyle'],'@style/PepouzDialogAction')
            action=root.find("style[@name='PepouzDialogAction']")
            self.assertEqual(action.get('parent'),'@android:style/Widget.'+material+'.Button.Borderless')
            a={i.get('name'):i.text for i in action.findall('item')}
            self.assertEqual(a,{'android:minHeight':'48dp','android:minWidth':'48dp','android:textAllCaps':'false','android:textColor':'@color/pepouz_dialog_action'})
            palette={x.get('name'):x.text for x in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            for role in ('primary','error','onsurface','onsurfacevariant'):
                self.assertGreaterEqual(contrast(palette['pepouze_'+role],palette['pepouze_surface']),4.5,(folder,role))
            for bg in ('surface','background'):
                self.assertGreaterEqual(contrast(palette['pepouze_outline'],palette['pepouze_'+bg]),3,(folder,bg))
        ns='{http://schemas.android.com/apk/res/android}'
        for filename,role in (('pepouz_dialog_action','primary'),('pepouz_dialog_destructive_action','error')):
            selector=ET.parse(RES/'color'/(filename+'.xml')).getroot()
            items=selector.findall('item');self.assertEqual(len(items),2)
            self.assertEqual(items[0].get(ns+'state_enabled'),'false')
            self.assertEqual(items[0].get(ns+'alpha'),'0.65')
            self.assertEqual(items[0].get(ns+'color'),'@color/pepouze_outline')
            self.assertEqual(items[1].attrib,{ns+'color':'@color/pepouze_'+role})

    def test_destructive_dialog_only_styles_positive_action(self):
        root=ET.parse(RES/'values/pepouz_dialog_roles.xml').getroot()
        theme=root.find("style[@name='PepouzDestructiveDialog']")
        self.assertEqual(theme.get('parent'),'PepouzDialogTheme')
        self.assertEqual({i.get('name'):i.text for i in theme.findall('item')},
                         {'android:buttonBarPositiveButtonStyle':'@style/PepouzDestructiveAction'})
        action=root.find("style[@name='PepouzDestructiveAction']")
        self.assertEqual(action.get('parent'),'PepouzDialogAction')
        self.assertEqual(action.find("item[@name='android:textColor']").text,'@color/pepouz_dialog_destructive_action')
        t=source('TestCenterActivity')
        self.assertEqual(t.count('new AlertDialog.Builder(this,R.style.PepouzDestructiveDialog)'),2)
        for title in ('ui_replace_report','ui_clear_report'):
            self.assertIn('new AlertDialog.Builder(this,R.style.PepouzDestructiveDialog).setTitle(R.string.'+title+')',t)
        self.assertNotIn('PepouzDestructiveDialog',source('MainActivity')+source('SecurityDiagnosticActivity'))
        self.assertIn('setPositiveButton("Remplacer",(d,w)->startEndurance(minutes))',t)
        self.assertIn('setNegativeButton("Annuler",null).setPositiveButton("Effacer"',t)

    def test_native_form_targets_and_privacy_unchanged(self):
        t=source('TestCenterActivity'); m=source('MainActivity')
        self.assertNotIn('new CheckBox(',t)
        self.assertNotIn('new EditText(',t)
        self.assertIn('e.setMinHeight(dp(48));e.setMinimumHeight(dp(48))',m)
        self.assertIn('PrivacyUi.privateInput(e)',m)
        self.assertIn('dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener',m)

    def test_native_launch_theme(self):
        ns='{http://schemas.android.com/apk/res/android}'
        app=ET.parse(MAIN/'AndroidManifest.xml').getroot().find('application')
        self.assertEqual(app.get(ns+'theme'),'@style/AppTheme')
        launcher=app.find("activity[@"+ns+"name='.MainActivity']")
        # Only the main entry point receives a starting-window theme.
        self.assertEqual(launcher.get(ns+'theme'),'@style/PepouzLaunchTheme')
        self.assertEqual([a.get(ns+'name') for a in app.findall('activity') if a.get(ns+'theme')=='@style/PepouzLaunchTheme'],['.MainActivity'])
        self.assertEqual(len([a for a in app.findall('activity') if a.find("intent-filter/category[@"+ns+"name='android.intent.category.LAUNCHER']") is not None]),1)
        for folder in ('values','values-v31'):
            launch=ET.parse(RES/folder/'launch_theme.xml').getroot().find("style[@name='PepouzLaunchTheme']")
            self.assertEqual(launch.get('parent'),'AppTheme')
            items={i.get('name'):i.text for i in launch.findall('item')}
            expected=({'android:windowBackground':'@drawable/pepouz_launch_background'} if folder=='values' else
                      {'android:windowSplashScreenBackground':'@color/pepouze_background','android:windowSplashScreenAnimatedIcon':'@mipmap/ic_launcher'})
            self.assertEqual(items,expected)
        main=source('MainActivity')
        create=main.split('void onCreate(Bundle b)',1)[1].split('private LinearLayout page(',1)[0]
        self.assertLess(create.index('setTheme(R.style.AppTheme)'),create.index('super.onCreate(b)'))
        self.assertEqual(main.count('setTheme(R.style.AppTheme)'),1)
        self.assertNotIn('setKeepOnScreenCondition',main)
        self.assertNotIn('Thread.sleep(',create)
        for folder in ('values-v35','values-night-v35'):
            style=ET.parse(RES/folder/'styles.xml').getroot().find("style[@name='AppTheme']")
            self.assertEqual(style.find("item[@name='android:windowOptOutEdgeToEdgeEnforcement']").text,'true')

    def test_launch_background_uses_locked_logotype(self):
        ns='{http://schemas.android.com/apk/res/android}'
        layer=ET.parse(RES/'drawable/pepouz_launch_background.xml').getroot()
        self.assertEqual(layer.tag,'layer-list')
        items=layer.findall('item')
        self.assertEqual(len(items),2)
        self.assertEqual(items[0].get(ns+'drawable'),'@color/pepouze_background')
        self.assertEqual(items[1].get(ns+'drawable'),'@drawable/pepouz_brand_logo')
        self.assertEqual(items[1].get(ns+'gravity'),'center')
        for folder in ('drawable','drawable-night'):
            logo=ET.parse(RES/folder/'pepouz_brand_logo.xml').getroot()
            self.assertEqual(items[1].get(ns+'width'),logo.get(ns+'width'))
            self.assertEqual(items[1].get(ns+'height'),logo.get(ns+'height'))

    def test_functional_glyphs_not_status_claims(self):
        ns='{http://schemas.android.com/apk/res/android}'
        for name in ('home','shield','activity','apps','bell','filter','settings','tests'):
            glyph=ET.parse(RES/'drawable'/('ic_pepouze_'+name+'.xml')).getroot()
            for k,v in (('width','24dp'),('height','24dp'),('viewportWidth','24'),('viewportHeight','24')):
                self.assertEqual(glyph.get(ns+k),v,name)
            for path in glyph.iter('path'):
                for k,v in (('strokeColor','@color/pepouze_onsurface'),('strokeWidth','1.8'),('strokeLineCap','round'),('strokeLineJoin','round'),('fillColor','#00000000')):
                    self.assertEqual(path.get(ns+k),v,(name,k))
        shield=ET.parse(RES/'drawable/ic_pepouze_shield.xml').getroot().find('path')
        self.assertEqual(shield.get(ns+'pathData'),'M12 2 L21 6 V12 Q21 18 12 22 Q3 18 3 12 V6 Z')
        self.assertIn('getString(R.string.ui_domains),this::exceptions,R.drawable.ic_pepouze_filter,false',source('MainActivity'))

    def test_functional_icons_v28(self):
        ns='{http://schemas.android.com/apk/res/android}'
        original=ET.parse(RES/'drawable/pepouz_launcher_monochrome.xml').getroot()
        notice=ET.parse(RES/'drawable/ic_pepouze_notification.xml').getroot()
        paths=list(notice.iter('path'))
        self.assertEqual(len(paths),1)  # neutral, no smiling state in notifications
        self.assertEqual(paths[0].get(ns+'pathData'),next(original.iter('path')).get(ns+'pathData'))
        self.assertEqual(paths[0].get(ns+'strokeColor'),'#FFFFFFFF')
        home=ET.parse(RES/'drawable/ic_pepouze_home.xml').getroot().find('path')
        self.assertEqual(home.get(ns+'strokeColor'),'@color/pepouze_onsurface')
        self.assertEqual(home.get(ns+'strokeWidth'),'1.8')
        self.assertIn('setSmallIcon(R.drawable.ic_pepouze_notification)',source('Notifications'))
        vpn=source('DnsVpn')
        self.assertIn('setSmallIcon(notificationIcon(message))',vpn)
        glyphs=set()
        for name in ('active','warning','progress','pause','error'):
            glyph=ET.parse(RES/'drawable'/('ic_pepouze_notify_'+name+'.xml')).getroot()
            self.assertEqual(glyph.get(ns+'width'),'24dp')
            self.assertEqual(glyph.get(ns+'height'),'24dp')
            path=glyph.find('path')
            self.assertEqual(path.get(ns+'fillColor'),'#FFFFFFFF')
            glyphs.add(path.get(ns+'pathData'))
            self.assertIn('R.drawable.ic_pepouze_notify_'+name,vpn)
        self.assertEqual(len(glyphs),5)

    def test_plain_dynamic_messages_preserve_guards(self):
        strings={x.get('name'):x.text for x in ET.parse(RES/'values/strings.xml').getroot().findall('string')}
        for key in ('ui_audit_import_need_test','ui_audit_import_interrupted','ui_audit_import_invalid','ui_audit_export_lost'):
            self.assertIn('R.string.'+key,source('TestCenterActivity'))
            self.assertTrue(strings[key])
        self.assertIn('sans conclusion ni calcul d’écart',strings['ui_audit_import_help'])
        self.assertIn('if(current==null)',source('TestCenterActivity'))
        self.assertIn('if(!expected||current==null)',source('TestCenterActivity'))
        for key in ('refresh_status','filter_status','apk_status'):
            self.assertIn('putString("'+key+'"',source('RefreshJob'))
        security=source('SecurityRulePublication')
        self.assertIn('protection==Protection.ACTIVE&&!tunnelReady',security)
        self.assertIn('Protection non confirmée',security)
        self.assertIn('String protectionText(){return protection.description();}',security)


    def test_signed_maintenance_receipts_and_unmetered_apk(self):
        main=source('MainActivity');rules=source('Rules');job=source('RefreshJob');updates=source('Updates')
        self.assertIn('lastAdsCheck!=checked',main)
        self.assertIn('RefreshPlan.confirmedCheck',main)
        self.assertIn('signed_advertising_checked_sequence',main)
        self.assertIn('Rules.maintenanceError',main)
        self.assertIn('remove(key+"_error").commit()',rules)
        self.assertIn('recordMaintenanceFailure(c,key)',rules)
        startup=rules[rules.index('static boolean needsInitialFilterCheck'):rules.index('static long lastCheck')]
        self.assertIn('maintenanceLastCheck(prefs,"signed_advertising_checked")',startup)
        self.assertIn('maintenanceLastCheck(prefs,"signed_security_checked")',startup)
        for key in ('filter_schedule_status','security_schedule_status','initial_filter_schedule_status','apk_schedule_status'):
            self.assertIn('"'+key+'"',job)
            self.assertIn('"'+key+'"',main)
        self.assertIn('cm.isActiveNetworkMetered()',job)
        self.assertLess(updates.index('if(!unmetered.getAsBoolean())'),updates.index('Net.get(r.url(), true'))

    def test_plain_language_keeps_protection_limits(self):
        strings={x.attrib['name']: x.text or '' for x in ET.parse(RES/'values/strings.xml').getroot().findall('string')}
        self.assertEqual(strings['protection_active'], 'Filtrage actif')
        self.assertEqual(strings['protection_inactive'], 'Protection désactivée')
        self.assertIn('Outils avancés, et Activité et diagnostics',strings['brand_error_detail'])
        self.assertIn('applications exclues',strings['brand_active_detail'])
        for key in ('dns_outage_udp_detail','tcp_degraded_detail'):
            self.assertIn('Une partie du filtrage réseau ne fonctionne plus',strings[key])
            self.assertIn('réactivez',strings[key])
        self.assertIn('DNS TCP indisponible',strings['tcp_degraded_detail'])
        self.assertIn('inaccessibles',strings['dns_outage_udp_detail'])
        for fragment in ('Cloudflare ou Google','HTTPS','Un seul VPN','blocage hors VPN','ne vous rend pas anonyme'):
            self.assertIn(fragment,strings['brand_limits'])
        for fragment in ('example.com','domaines publics de démonstration','Cloudflare, Google et CleanBrowsing','HTTPS'):
            self.assertIn(fragment,strings['test_network_consent'])
        self.assertIn('Aucun rapport n’est envoyé automatiquement',strings['ui_tests_intro'])
        self.assertIn('ne prouvent pas',strings['ui_tests_intro'])
        self.assertIn('1 024 domaines et 32 768 caractères',strings['ui_domain_help'])
        self.assertIn('20 secondes',strings['memory_probe_help'])
        self.assertIn('écran d’accueil du téléphone',strings['memory_probe_help'])
        self.assertIn('ne seront pas modifiés',strings['ui_clear_report_detail'])

    def test_v29_editorial_strings_and_actions(self):
        root=ET.parse(RES/'values/strings.xml').getroot()
        strings={n.get('name'):n.text or '' for n in root.findall('string')}
        expected={
            'ui_filters_active':'Pépouz’ vous protège',
            'ui_filters_partial':'Protection limitée',
            'error_title':'Protection indisponible',
            'ui_pause_active':'Pépouz’ est en pause',
            'tcp_starting':'Activation en cours',
            'ui_filters_checking':'Vérification nécessaire',
            'pause_protection':'Mettre en pause',
            'ui_resume_now':'Réactiver la protection',
            'ui_stop_durable_title':'Désactiver la protection ?',
            'ui_stop_durable_action':'Désactiver',
            'ui_apps_confirm_action':'Confirmer l’exclusion',
            'ui_run_tests':'Lancer tous les tests',
            'ui_export_test_report':'Exporter le rapport',
        }
        for key,value in expected.items():
            self.assertEqual(strings[key],value,key)
        for key in ('welcome_message','ui_settings_about_help'):
            self.assertIn('100 % gratuit',strings[key])
            self.assertIn('par Pépouz’',strings[key])
            self.assertIn('certaines connexions vers des sites malveillants',strings[key])
            self.assertEqual(root.find(f"string[@name='{key}']").get('formatted'),'false')
        self.assertIn('fournisseurs DNS tiers',strings['ui_settings_privacy_help'])
        self.assertIn('ne remplace pas un antivirus',strings['brand_limits'])
        self.assertIn('modèle du téléphone',strings['support_privacy'])
        self.assertIn('setPositiveButton(R.string.ui_apps_confirm_action',source('MainActivity'))
        self.assertIn('setPositiveButton(R.string.ui_stop_durable_action',source('MainActivity'))
        self.assertIn('C’est parti !',strings['welcome_done'])
        self.assertIn('Il ne mesure pas les publicités retirées',strings['ui_lifetime_advertising_help'])

    def test_v29_filter_retry_preserves_vpn_and_user_choices(self):
        main=source('MainActivity');job=source('RefreshJob');vpn=source('DnsVpn');plan=source('RefreshPlan')
        action=main.split('private void primaryAction()',1)[1].split('private void selectTab(',1)[0]
        ready=action.split('if(DnsVpn.active&&DnsVpn.tcpHealth.state()==TcpHealth.State.READY&&!DnsVpn.dnsOutage)',1)[1].split('if(DnsVpn.active&&AutoStart.canResume',1)[0]
        self.assertIn('displayedAction==R.string.retry&&view.securityRequested&&view.advertisingRequested',ready)
        self.assertIn('RefreshJob.retryFilters(this)',ready)
        self.assertIn('selectTab(MainTab.PROTECTION);refreshSoon();return;',ready)
        for forbidden in ('toggleVpn(', 'closeTunnel(', 'startForegroundService(', 'setSecurityRequested(', 'setAdvertisingRequested('):
            self.assertNotIn(forbidden,ready)
        retry=job.split('static boolean retryFilters(Context c)',1)[1].split('private static boolean ensure(',1)[0]
        self.assertIn('ensure(j,new JobInfo.Builder(FILTER_NOW,n).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())',retry)
        self.assertIn('return job==APK||job==MANUAL;',plan)
        self.assertIn('j.getPendingJob(job.getId())!=null||j.schedule(job)==JobScheduler.RESULT_SUCCESS',job)
        self.assertIn('case TRANSITION: title=R.string.ui_filters_checking;description=R.string.ui_filters_checking_detail;',main)
        self.assertIn('state==HomeUiState.TRANSITION?R.string.ui_verify_protection:',main)
        self.assertIn('case TRANSITION: message=R.string.ui_filters_checking;break;',vpn)

    def test_v29_activity_counters_use_one_aggregate_and_skip_unchanged_formatting(self):
        main=source('MainActivity')
        section=main.split('if(activityCount!=null&&selectedTab==MainTab.ACTIVITY)',1)[1].split('if(details!=null',1)[0]
        self.assertEqual(section.count('activityStats.passiveTotals()'),1)
        self.assertNotIn('blockedForUi()',section)
        self.assertIn('long blocked=session==null?-1:session.blocked;',section)
        self.assertIn('if(lifetimeAdvertising!=lastActivityLifetime)',section)
        self.assertIn('if(total!=lastSessionTotal||blocked!=lastSessionBlocked||failed!=lastSessionFailed)',section)
        self.assertIn('lastSessionTotal=total;lastSessionBlocked=blocked;lastSessionFailed=failed;',section)
        self.assertIn('session==null?getString(R.string.ui_session_unavailable)',section)

    def test_v29_integration_actions_and_notification_semantics(self):
        main=source('MainActivity');vpn=source('DnsVpn');notifications=source('Notifications')
        strings={n.get('name'):n.text for n in ET.parse(RES/'values/strings.xml').getroot() if n.tag=='string'}
        self.assertEqual(strings['ui_protection_normal'],'Votre protection fonctionne normalement')
        self.assertEqual(strings['welcome_activate'],'Activer ma protection !')
        self.assertIn('case BOTH:title=R.string.ui_filters_active;description=R.string.ui_protection_normal',main)
        self.assertIn('else if(both&&excludedApps)description=R.string.brand_active_detail',main)
        self.assertIn('if(displayedAction!=R.string.pause_protection&&(DnsVpn.active||DnsVpn.recovering))',main)
        self.assertIn('if(displayedAction==R.string.pause_protection&&!DnsVpn.active&&!DnsVpn.recovering)',main)
        self.assertIn('activityStats.passiveTotals()',main)
        self.assertIn('session.total,session.failed',main)
        self.assertLess(main.index('if(!ok){Toast.makeText'),main.index('setTitle(R.string.ui_install_confirm_title)'))
        self.assertIn('setContentTitle(getString(title)).setContentText(getString(body))',vpn)
        self.assertIn('R.string.notification_exception_message:R.string.notification_active_message',vpn)
        self.assertIn('R.drawable.ic_pepouze_notify_unknown',vpn)
        self.assertIn('R.drawable.ic_pepouze_notify_stopped',notifications)
        for key in ('active','limited','incident','pause','start','unknown','stopped','exception'):
            self.assertTrue(strings['notification_'+key+'_message'])
        ns='{http://schemas.android.com/apk/res/android}'
        for state in ('active','warning','error','progress','pause','unknown','stopped'):
            path=ET.parse(RES/'drawable'/('ic_pepouze_notify_'+state+'.xml')).getroot().find('path')
            self.assertTrue(path.get(ns+'pathData').startswith('M12,2 L21,6'))
            self.assertEqual(path.get(ns+'fillColor'),'#FFFFFFFF')
        self.assertIn('versionCode 38', (ROOT/'app/build.gradle').read_text())
        self.assertIn("VERSION, CODE = '0.9.1', 38", (ROOT/'scripts/prepare-private-production.py').read_text())

    def test_brand_visible_text_and_notification_ids(self):
        for name in ('MainActivity','TestCenterActivity','SecurityDiagnosticActivity','Notifications','CyberSelfTest','DeviceSecurityCheck','AppPermissionCheck','MemoryProbe','EnduranceLog'):
            self.assertNotIn('Pépouze',source(name))
        n=source('Notifications')
        self.assertIn('new NotificationChannel("vpn",c.getString(R.string.notification_channel_vpn)',n)
        self.assertIn('new NotificationChannel("updates",c.getString(R.string.notification_channel_updates)',n)
        self.assertIn('notify(2,new Notification.Builder(c,"updates")',n)
        self.assertIn('setContentText(c.getString(R.string.notification_update_ready))',n)
        self.assertIn('PEPOUZ TEST REPORT v2',source('TestCenterActivity'))
        self.assertIn('"pépouz-rapport-"',source('TestCenterActivity'))
        self.assertIn('"User-Agent","Pepouz"',source('Net'))
        for name in ('CyberSelfTest','DeviceSecurityCheck','AppPermissionCheck'):
            self.assertIn("Pépouz' —",source(name));self.assertIn('(format 2)' if name=='DeviceSecurityCheck' else '(format 1)',source(name))

    def test_obsolete_brand_excluded_from_visible_text_and_filenames(self):
        import re, unicodedata
        # The only surviving legacy literals are protocol/schema identifiers,
        # exact network endpoints and private temp/thread names.
        # Do not silently add visible labels or exported filenames to this list.
        allowed = {'AuditCampaignFile.java': ['"pepouze.campaign.v1"', '"pepouze.campaign.v2"'],
         'AuditExport.java': ['"# pepouze.audit.archive.v1\\n# SHA-256; intégrité, pas authenticité\\n"'],
         'AuditPortableComparison.java': ['"pepouze.comparison.declarations.v2\\nreference=UNAUTHENTICATED\\nprotocol="'],
         'CyberSelfTest.java': ['"pepouze-cyber-test-"'],
         'DelegatedFeedTrust.java': ['"pepouze.feed-delegation.v1"', '"pepouze.feed-delegation.v2"'],
         'OfficialAdsRecipe.java': ['"https://pepouze-filters.pages.dev/"'],
         'RuleStaging.java': ['"pepouze-rules-"'],
         'Rules.java': ['"https://pepouze-filters.pages.dev/signed-advertising-domains.txt"',
                        '"https://pepouze-filters.pages.dev/signed-advertising-manifest.txt"',
                        '"https://raw.githubusercontent.com/aurelien8485838/Pepouze/"'],
         'SecurityFeedManifest.java': ['"pepouze.advertising-feed.v1"', '"pepouze.security-feed.v1"'],
         'SelfTest.java': ['"pepouze.selftest.csv.v1"',
                           '"{\\"schema\\":\\"pepouze.selftest.v1\\",\\"summary\\":{\\"pass\\":"'],
         'TestCenterActivity.java': ['"pepouze-self-test"'],
         'UpdatePolicy.java': ['"https://github.com/aurelien8485838/Pepouze/releases/download/"'],
         'Updates.java': ['"https://api.github.com/repos/aurelien8485838/Pepouze/releases/latest"']}
        matcher = re.compile(r'p[eé]pouze', re.IGNORECASE)
        lexer = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"')
        for path in (ROOT/'app/src').rglob('*.java'):
            for match in lexer.finditer(path.read_text()):
                literal=match.group()
                if literal.startswith('"') and matcher.search(unicodedata.normalize('NFC',literal)):
                    self.assertIn(literal,allowed.get(path.name,[]),(path,literal))
        for path in (ROOT/'app/src').rglob('*.xml'):
            tree=ET.parse(path).getroot()
            # Resource references such as @color/pepouze_primary are not text.
            visible=list(tree.iter('string'))
            for plural in tree.iter('plurals'):
                visible.extend(plural.findall('item'))
            for node in visible:
                value=''.join(node.itertext())
                if matcher.search(unicodedata.normalize('NFC',value)):
                    self.assertEqual((node.get('name'),value),
                        ('about_source_code','Dépôt du projet : https://github.com/aurelien8485838/Pepouze'))
        self.assertIn('"pépouz-rapport-"',source('TestCenterActivity'))
        self.assertIn('PEPOUZ TEST REPORT v2',source('TestCenterActivity'))
        for filename in ('pépouz-permissions.txt','pépouz-securite-android.txt','pépouz-autotests-cyber.txt'):
            self.assertIn('"'+filename+'"',source('SecurityDiagnosticActivity'))
        self.assertIn('".pepouz.tsv"',source('AuditExport'))
        self.assertIn('"pépouz.apk"',source('ApkProvider'))

    def test_security_status_distinct_from_tunnel(self):
        s=source('MainActivity')
        self.assertIn('securityStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)',s)
        self.assertIn('Rules.ChoiceView choiceView=Rules.choiceView(this);',s)
        self.assertIn('SecurityRulePublication.State actualSecurity=choiceView.actual;',s)
        self.assertIn('setIfChanged(securityStatus,securityMessage)',s)
        self.assertIn('full&&settled?R.string.ui_cyber_on:R.string.ui_cyber_unconfirmed',s)
        self.assertIn('setIfChanged(protectionSecurity,actualSecurity.homeProtectionText(full&&choiceView.stable&&!securityPending&&!securityWriteFailed&&!securityBusy))',s)
        self.assertIn('R.string.ui_security_status',s)
        self.assertIn('protection==Protection.ACTIVE&&!tunnelReady',source('SecurityRulePublication'))
    def test_remote_security_summary_requires_admission(self):
        main=source('MainActivity')
        vpn=source('DnsVpn')
        state=source('HomeUiState')
        self.assertIn('return local||(approvedRoute&&observedProtectiveRoute);',state)
        self.assertIn('HomeUiState.securityCoverage(localSecurity,H4Admission.APPROVED_ROUTE,remoteSecurity)',main)
        self.assertIn('H4Admission.APPROVED_ROUTE,protectiveRouteConfigured()',vpn)
        self.assertIn('service.dnsRouteChoice==1&&service.requestedDnsRoute()==1',vpn)
        self.assertIn('active&&!recovering&&!dnsOutage',vpn)
        self.assertIn('H4Admission.APPROVED_ROUTE?R.string.ui_cyber_remote_configured:R.string.ui_cyber_remote_recipe',main)
        self.assertIn('if(remoteSecurity&&!localSecurity&&full&&settled)setIfChanged(protectionSecurity,securityMessage);',main)

    def test_shared_security_diagnostics_entry_points(self):
        main=source('MainActivity'); center=source('TestCenterActivity'); shared=source('SecurityDiagnosticActivity')
        for host in (main,center):
            self.assertIn('extends SecurityDiagnosticActivity',host)
            self.assertIn('super.onResume()',host)
            self.assertIn('super.onPause()',host)
            self.assertIn('super.onActivityResult(',host)
        self.assertIn('this::deviceSecurity',main)
        self.assertIn('getString(R.string.ui_device_security)',main)
        self.assertNotIn('getActiveAdmins()',main)
        self.assertIn('UnifiedAudit.observe(r,"DEVICE-ADMIN"',center)
        self.assertIn('CyberSelfTest.run(getCacheDir().toPath())',center)
        self.assertIn('if(request==SECURITY_EXPORT)receiveSecurityExport(code,data);',shared)
        self.assertIn('securityResumed=false;invalidateSecurityDelivery();super.onPause();',shared)
        self.assertIn('!securityResumed||request!=permissionsRequest',shared)
        self.assertNotIn('SecurityDiagnosticActivity',(MAIN/'AndroidManifest.xml').read_text())
        self.assertIn('private static final int SECURITY_EXPORT=12;',shared)
        self.assertIn('private static final int EXPORT=41, IMPORT=42;',center)
    def test_exception_status_tracks_applied_revision(self):
        s=source('MainActivity')
        r=source('Rules')
        self.assertIn('Rules.exceptionsPending()?View.VISIBLE:View.GONE',s)
        self.assertIn('Rules.isCurrentExceptionEdit(edit)',s)
        self.assertIn('applied&&!Rules.exceptionsPending()',s)
        self.assertEqual(r.count('exceptionRevision.published(merged.revision)'),2)
        self.assertEqual(r.count('synchronized(exceptionRevision)'),2)
        self.assertLess(r.index('putString("exceptions",raw)'),r.index('return exceptionRevision.saved()'))
        self.assertIn('revision=exceptionRevision.current()',r)
    def test_shared_native_style(self):
        for name in ('MainActivity','TestCenterActivity'):
            self.assertIn('BrandUi.content(scroll)',source(name))
            self.assertIn('BrandUi.button(',source(name))
        self.assertIn('scroll.setFillViewport(true)',source('BrandUi'))
    def test_headings_guarded(self):
        self.assertIn('if (Build.VERSION.SDK_INT >= 28) v.setAccessibilityHeading(true)',source('BrandUi'))
    def test_touch_target_and_text_wrap(self):
        s=source('BrandUi')
        for marker in ('b.setMinimumHeight(dp(c, BUTTON_MIN_HEIGHT_DP))','b.setMinHeight(dp(c, BUTTON_MIN_HEIGHT_DP))','BUTTON_MIN_HEIGHT_DP = 52','b.setSingleLine(false)','b.setMaxLines(Integer.MAX_VALUE)','b.setTextSize(row ? 20 : 18)','new LinearLayout.LayoutParams(-1, -2)'):
            self.assertIn(marker,s)
        t=source('TestCenterActivity')
        self.assertIn('return BrandUi.button(parent,label,task,0,false)',t)
        self.assertIn('return BrandUi.button(parent,label,task,0,true)',t)
    def test_approved_shared_geometry(self):
        s=source('BrandUi'); home=source('MainActivity')
        self.assertIn('BUTTON_RADIUS_DP = 32',s)
        self.assertIn('CARD_RADIUS_DP = 24',s)
        self.assertIn('int radius = BUTTON_RADIUS_DP',s)
        self.assertIn('surface = shape(c, color, CARD_RADIUS_DP)',s)
        self.assertIn('hero.setSurfaceColor(bg)',home)
        self.assertIn('CARD_PADDING_DP = 16',s)
        self.assertIn('int pad = dp(c, CARD_PADDING_DP)',s)
        self.assertIn('setPadding(0, pad / 2, 0, pad / 2)',s)
        self.assertIn('PRIMARY_MIN_HEIGHT_DP = 64',s)
        self.assertNotIn('rounded(bg,24)',home)
        self.assertNotIn('card(l,R.color.pepouze_surface,24)',home)
    def test_card_shared_and_noninteractive(self):
        s=source('BrandUi'); home=source('MainActivity')
        card=s.split('static final class Card extends LinearLayout',1)[1].split('static Button button(',1)[0]
        for marker in ('setBackground(surface)','lp.bottomMargin = dp(c, CARD_GAP_DP)','surface.setColor(getContext().getColor(color))'):
            self.assertIn(marker,card)
        self.assertNotIn('setOnClickListener',card)
        self.assertNotIn('setStroke',card) # Visage: no frame around a group
        self.assertEqual(home.count('BrandUi.card(l,R.color.pepouze_surface)'),1)
        self.assertIn('body = card(parent, R.color.pepouze_surface)',s)
        self.assertIn('if(heroBackground!=bg){hero.setSurfaceColor(bg);if(protectionCard!=null)protectionCard.setSurfaceColor(bg);heroBackground=bg;}',home)
        self.assertNotIn('hero.setBackground(',home)
    def test_shared_body_text_and_density(self):
        s=source('BrandUi')
        for marker in ('t.setTextSize(sizeSp)','t.setGravity(gravity)','t.setPadding(0, dp(c, TEXT_PADDING_DP), 0, dp(c, TEXT_PADDING_DP))'):
            self.assertIn(marker,s)
        self.assertIn('BrandUi.text(this,s,size,Gravity.CENTER)',source('MainActivity'))
        self.assertIn('BrandUi.text(this,value,size,android.view.Gravity.START | android.view.Gravity.TOP)',source('TestCenterActivity'))
        for name in ('MainActivity','TestCenterActivity'):
            self.assertIn('return BrandUi.dp(this,',source(name))
    def test_destructive_button_role_keeps_confirmation_and_contrast(self):
        s=source('BrandUi'); audit=source('TestCenterActivity')
        self.assertIn('enum ButtonStyle { PRIMARY, SECONDARY, DESTRUCTIVE }',s)
        self.assertIn('int fg = destructive ? R.color.pepouze_error',s)
        self.assertNotIn('this::confirmClearEndurance',audit)
        self.assertIn('setPositiveButton("Effacer",(d,w)->{if(endurance().isBusy())',audit)
        for folder in ('values','values-night'):
            p={x.get('name').removeprefix('pepouze_'):x.text for x in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            self.assertGreaterEqual(contrast(p['error'],p['surface']),4.5,folder)
            self.assertGreaterEqual(contrast(p['onsurfacevariant'],p['background']),4.5,folder)
    def test_ui_decision_registry(self):
        with (ROOT/'docs/ui-ux/DECISIONS.tsv').open(encoding='utf-8',newline='') as f:
            rows=list(csv.DictReader(f,delimiter='\t'))
        self.assertEqual(len(rows),300)
        self.assertEqual(collections.Counter(r['atelier'] for r in rows),{'2':40,'3':50,'4':60,'5':70,'6':40,'7':40})
        self.assertEqual(len({r['id'] for r in rows}),300)
        self.assertEqual(collections.Counter(r['statut'] for r in rows),{'VALIDE':259,'VALIDE_MODIFIE':1,'PROPOSE':40})
        self.assertTrue(all(r['statut']=='PROPOSE' for r in rows if r['atelier']=='7'))
        self.assertTrue(all(r['statut'] in ('VALIDE','VALIDE_MODIFIE') for r in rows if r['atelier']!='7'))
        for a,count in ((2,40),(3,50),(4,60),(5,70),(6,40),(7,40)):
            self.assertEqual([r['id'] for r in rows if r['atelier']==str(a)],[f'UX-{a}-{i:02}' for i in range(1,count+1)])
        byid={r['id']:r for r in rows}
        self.assertEqual(byid['UX-2-06']['choix'],'52 dp')
        self.assertEqual(byid['UX-2-07']['choix'],'16 dp')
        self.assertEqual(byid['UX-4-02']['statut'],'VALIDE_MODIFIE')
        for word in ('souriant vert','orange neutre','rouge sans sourire'):
            self.assertIn(word,byid['UX-4-02']['choix'])
        self.assertTrue(all(all(r[k].strip() for k in ('categorie','decision','choix')) for r in rows))
    def test_focus_and_disabled_states(self):
        s=source('BrandUi')
        for marker in ('-android.R.attr.state_enabled','android.R.attr.state_focused','focused.setStroke(dp(c, 3)','new RippleDrawable'):
            self.assertIn(marker,s)
    def test_color_pairs_both_themes(self):
        for folder in ('values','values-night'):
            p={x.get('name').removeprefix('pepouze_'):x.text for x in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            for fg,bg in (('onprimary','primary'),('onsurface','surface'),('onsurfacevariant','background'),('onprimarycontainer','primarycontainer')):
                self.assertGreaterEqual(contrast(p[fg],p[bg]),4.5,(folder,fg,bg))
    def test_development_center_is_not_a_release_entry_point(self):
        s=source('MainActivity')
        self.assertIn('if(BuildConfig.DEBUG){\n            LinearLayout testsCard=',s)
        self.assertIn('private void openTests(){\n        if(!BuildConfig.DEBUG)return;',s)
        app=source('PepouzeApp')
        self.assertIn('if(BuildConfig.DEBUG){memoryProbe=new MemoryProbe();enduranceProbe=new EnduranceProbe(this);registerActivityLifecycleCallbacks(this);}',app)
        self.assertIn('if(BuildConfig.DEBUG&&memoryProbe!=null)memoryProbe.started();',app)
        self.assertIn('if(BuildConfig.DEBUG&&memoryProbe!=null)memoryProbe.stopped();',app)

    def test_secondary_pages_are_lazy_and_restore_visited_state(self):
        s=source('MainActivity')
        create=s.split('public void onCreate(Bundle b)',1)[1].split('private void ensurePage(',1)[0]
        self.assertNotIn('BrandUi.heading(protection,',create)
        self.assertNotIn('BrandUi.heading(activity,',create)
        self.assertNotIn('BrandUi.heading(preferences,',create)
        for key,tab,field in (('built_protection','PROTECTION','protectionCard'),('built_activity','ACTIVITY','activityCount'),('built_settings','SETTINGS','settings')):
            self.assertIn(f'if(b.getBoolean("{key}"))ensurePage(MainTab.{tab},b);',create)
            self.assertIn(f'out.putBoolean("{key}",{field}!=null)',s)
        select=s.split('private void selectTab(',1)[1].split('void onBackPressed()',1)[0]
        self.assertLess(select.index('ensurePage(next,null)'),select.index('render()'))
        self.assertIn('if(protectionCard!=null&&selectedTab==MainTab.PROTECTION){',s)
        render=s.split('private void render()',1)[1].split('private void diagnostic()',1)[0]
        visible=render.index('if(protectionCard!=null&&selectedTab==MainTab.PROTECTION){')
        self.assertGreater(render.index('renderSecurityChoice(choiceView)',visible),visible)
        self.assertGreater(render.index('AppExclusions.current(this)',visible),visible)
        self.assertIn('if(activityCount!=null&&selectedTab==MainTab.ACTIVITY)',s)
        self.assertIn('if(details!=null&&selectedTab==MainTab.SETTINGS)',s)
        self.assertIn('if(b==null)return;',s.split('private void updateInstallControl(Button b)',1)[1])
        self.assertIn('if(protectionException!=null&&protectionException.getVisibility()!=exceptionVisibility)',s)

    def test_home_sections_ordered(self):
        s=source('MainActivity')
        positions=[s.index(marker) for marker in ('hero=BrandUi.card(l,','BrandUi.heading(protection,R.string.ui_tab_protection)','BrandUi.heading(protection,R.string.ui_filter_settings)','BrandUi.heading(activity,R.string.ui_tab_activity)','BrandUi.heading(activity,R.string.ui_activity_tools)','BrandUi.heading(preferences,R.string.ui_tab_settings)','BrandUi.Section updatesSection=','settings=new BrandUi.Section(preferences,R.string.ui_settings_about_title')]
        self.assertEqual(positions,sorted(positions))
    def test_status_announcement_only_when_changed(self):
        s=source('MainActivity')
        self.assertEqual(s.count('ACCESSIBILITY_LIVE_REGION_POLITE'),12)
        self.assertIn('appExclusionStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)',s)
        self.assertIn('if(exceptionStatus.getVisibility()!=exceptionVisibility)',s)
        for view in ('protectionTitle','protectionSecurity','securityCommandStatus','advertisingStatus','homeAdvertisingStatus','homeRefreshStatus'):
            self.assertIn(view+'.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)',s)
            self.assertIn('setIfChanged('+view+',',s)
        self.assertIn('securityStatus.setAccessibilityLiveRegion',s)
        self.assertIn('setIfChanged(securityStatus,',s)
        self.assertIn('status.setAccessibilityLiveRegion',s)
        self.assertIn('if(!android.text.TextUtils.equals(v.getText(),value))v.setText(value)',s)
        self.assertIn('setIfChanged(status,',s)
        self.assertIn('setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO)',source('FaceView'))
    def test_manual_labels_and_state(self):
        s=source('TestCenterActivity')
        self.assertIn('result.setSaveEnabled(false)',s)
        self.assertIn('Non vérifié automatiquement',s)
        for marker in ('new Spinner(','new EditText(','putIntArray("manual"','PrivacyUi.privateInput(notes)'):
            self.assertNotIn(marker,s)

    def test_install_handoff_guard(self):
        s=source('MainActivity').split('private void installUpdate()',1)[1]
        for marker in ('if(checkingInstall)return','Updates.verifiedUri(app)','if(isFinishing()||isDestroyed())return','if(!resumed)return','Intent.FLAG_GRANT_READ_URI_PERMISSION'):
            self.assertIn(marker,s)
        self.assertLess(s.index('if(!resumed)return'),s.index('startActivity('))
    def test_release_and_resources(self):
        workflow=(ROOT/'.github/workflows/android.yml').read_text()
        self.assertIn('branches: [codex/experimental-dns-21f23, codex/jalon-1-21f119, codex/jalon-2-recette]',workflow)
        self.assertIn('python3 scripts/test-ui-policy.py',workflow)
        self.assertIn('if: ${{ false }}',workflow)
        strings={x.get('name'):x.text for x in ET.parse(RES/'values/strings.xml').getroot()}
        self.assertEqual(strings['brand_slogan'],'Naviguez l’esprit tranquille.')
        self.assertEqual(strings['protection_active'],'Filtrage actif')
        self.assertEqual(strings['app_name'],"Pépouz\\'")

    def test_outline_error_and_primary_contrast(self):
        for folder in ('values','values-night'):
            p={x.get('name').removeprefix('pepouze_'):x.text for x in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            for fg,bg,limit in (('outline','background',3),('outline','surface',3),('error','surface',4.5),('primary','primarycontainer',3),('primary','surface',3)):
                self.assertGreaterEqual(contrast(p[fg],p[bg]),limit,(folder,fg,bg))
    def test_palette_matches_approved_visage_charter(self):
        import json
        tokens=json.loads((ROOT/'docs/branding/V3-VISAGE/tokens.json').read_text())['colors']
        for folder,mode in (('values','light'),('values-night','dark')):
            p={x.get('name').removeprefix('pepouze_'):x.text for x in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            for name,color in p.items():
                original={k.lower():v for k,v in tokens[mode].items()}
                self.assertEqual(color,original[name],(mode,name))
    def test_disclosure_is_explicit_and_hidden_by_default(self):
        s=source('BrandUi')
        for marker in ('setExpanded(false)','body.setVisibility(value ? View.VISIBLE : View.GONE)','R.string.ui_collapse : R.string.ui_expand','() -> setExpanded(!expanded)'):
            self.assertIn(marker,s)
    def test_settings_disclosure_preserves_actions(self):
        s=source('MainActivity')
        self.assertIn('LinearLayout options=settings.body',s)
        for target,action in (('preferences','this::exceptions'),('exclusionsCard','this::appExceptions'),('deviceCard','this::deviceSecurity'),('diagnosticCard','this::diagnostic'),('testsCard','this::openTests'),('updatesCard','RefreshJob.manual(this)'),('preferences','this::openNotificationSettings')):
            self.assertTrue(any('button('+target+',' in line and action in line for line in s.splitlines()),(target,action))
        for marker in ('RefreshJob.manual(this)','this::exceptions','this::appExceptions','Settings.ACTION_VPN_SETTINGS','Settings.ACTION_APP_NOTIFICATION_SETTINGS','this::diagnostic','TestCenterActivity.class','R.string.brand_limits'):
            self.assertIn(marker,s)
        self.assertLess(s.index('install=button(l,'),s.index('settings=new BrandUi.Section'))
        self.assertIn('out.putBoolean("settings_open",settings.isExpanded())',s)
        self.assertIn('settings.setExpanded(b.getBoolean("settings_open"))',s)
    def test_settings_cards_and_notification_failure(self):
        s=source('MainActivity')
        page=s.split('BrandUi.heading(preferences,R.string.ui_tab_settings)',1)[1].split('if(b!=null){',1)[0]
        for marker in ('updatesCard','this::openNotificationSettings','settings.body','R.string.ui_settings_privacy_help','BuildConfig.VERSION_NAME','R.string.brand_slogan','R.string.brand_limits'):
            self.assertIn(marker,page)
        self.assertIn('settingsInstall=button(updatesCard',page)
        method=s.split('private void openNotificationSettings(){',1)[1].split('private void openVpnSettings',1)[0]
        for marker in ('Settings.ACTION_APP_NOTIFICATION_SETTINGS','Settings.EXTRA_APP_PACKAGE,getPackageName()','ActivityNotFoundException|SecurityException','R.string.ui_settings_notifications_failed'):
            self.assertIn(marker,method)

    def test_settings_are_minimal_and_advertising_exception_scope_preserved(self):
        s=source('MainActivity')
        page=s.split('BrandUi.heading(preferences,R.string.ui_tab_settings)',1)[1].split('if(b!=null){',1)[0]
        for marker in ('button(preferences,getString(R.string.ui_domains),this::exceptions', 'settings=new BrandUi.Section(preferences,R.string.ui_settings_about_title', 'advancedSettings=new BrandUi.Section(preferences,R.string.ui_advanced_settings'):
            self.assertIn(marker,page)
        self.assertEqual(s.count('this::exceptions'),1)
        self.assertLess(page.index('this::exceptions'),page.index('settings=new BrandUi.Section'))
        self.assertLess(page.index('advancedSettings=new BrandUi.Section'),page.index('settings=new BrandUi.Section'))
        self.assertIn('protectionHelp(options,R.string.ui_settings_privacy_help)',page)
        self.assertIn('protectionHelp(options,R.string.brand_limits)',page)
        editor=s.split('private void openExceptions(',1)[1].split('private void appExceptions()',1)[0]
        self.assertIn('selectedTab!=MainTab.SETTINGS',editor)
        self.assertEqual(editor.count('getString(R.string.ui_protection_domains_help)'),2)
        strings={x.get('name'):x.text for x in ET.parse(RES/'values/strings.xml').getroot()}
        self.assertEqual(strings['ui_advanced_settings'],'Outils avancés')
        self.assertEqual(strings['ui_domains'],'Sites autorisés')

    def test_protection_grouping_and_warning_priority(self):
        s=source('MainActivity')
        page=s.split('BrandUi.heading(protection,R.string.ui_tab_protection)',1)[1].split('BrandUi.heading(activity',1)[0]
        for marker in ('BrandUi.card(protection,R.color.pepouze_surface)','ui_protection_cyber_help','ui_protection_device_help','ui_protection_apps_help','vpnDetails.body,R.string.brand_limits','this::openVpnSettings'):
            self.assertIn(marker,page)
        self.assertLess(page.index('protection.addView(protectionException)'),page.index('BrandUi.heading(protection,R.string.ui_security_status)'))
    def test_protection_confirmation_and_native_consent(self):
        main=source('MainActivity')
        s=main.split('private void toggleVpn()',1)[1].split('private boolean deliverChoice()',1)[0]
        self.assertLess(s.index('ui_protection_pause_title'),s.index('AutoStart.pause(this,minutes)'))
        self.assertIn('new int[]{5,15,30,60}',s)
        self.assertIn('setItems(new String[]',s)
        self.assertIn('if(!protectionActionAvailable()||!(DnsVpn.active||DnsVpn.recovering))return;',s)
        self.assertIn('if(permission==null){startVpn();return;}',s)
        self.assertLess(s.index('ui_protection_permission_detail'),s.index('startActivityForResult(current,10)'))
        self.assertIn('if(!protectionActionAvailable()||DnsVpn.active||DnsVpn.recovering)return;',s)
        # Duration selection, explicit confirmation and VPN consent are distinct.
        chooser, confirmation = s.split('setItems(new String[]', 1)
        confirmation, consent = confirmation.split('Intent permission=android.net.VpnService.prepare(this);', 1)
        positive = 'setPositiveButton(R.string.pause_protection,(confirm,ignored)->'
        before, execute = confirmation.split(positive, 1)
        cancel = 'setNegativeButton(android.R.string.cancel,null)'
        self.assertIn(cancel, chooser)
        self.assertIn(cancel, before)
        self.assertIn(cancel, consent)
        self.assertIn('ui_protection_pause_confirm_detail,minutes', before)
        self.assertNotIn('AutoStart.pause(', chooser + before + consent)
        self.assertEqual(execute.count('AutoStart.pause(this,minutes)'), 1)
        self.assertLess(execute.index('protectionActionAvailable()'), execute.index('AutoStart.pause(this,minutes)'))
        self.assertLess(execute.index('DnsVpn.lockdownNow()'), execute.index('AutoStart.pause(this,minutes)'))
        self.assertIn('AutoStart.finishPause(this)', execute)
        strings=ET.parse(RES/'values/strings.xml').getroot()
        self.assertIn('%1$d', strings.find("string[@name='ui_protection_pause_confirm_detail']").text)
        stop=main.split('private void stopDurably()',1)[1].split('private void startVpn()',1)[0]
        self.assertIn('selectedTab!=MainTab.SETTINGS||!advancedSettings.isExpanded()',stop)
        self.assertLess(stop.index('setPositiveButton'),stop.index('AutoStart.remember(this,false)'))
        self.assertIn('button(advanced,getString(R.string.ui_stop_durable),this::stopDurably',main)
        self.assertIn('temporaryPause?R.string.ui_resume_now',main)
        self.assertIn('DnsVpn.lockdownNow()',s)
        self.assertIn('DnsVpn.lockdownNow()',stop)

    def test_three_primary_destinations_and_nested_state_restoration(self):
        s=source('MainActivity')
        for marker in ('root.addView(host,new LinearLayout.LayoutParams(-1,0,1f))','buildBottomNavigation(root);','addPageNavigation(protection,R.string.ui_back,0,MainTab.SETTINGS,Gravity.START)','pages[selectedTab.ordinal()].setVisibility(View.GONE)','pages[next.ordinal()].setVisibility(View.VISIBLE)','MainTab.restore(b==null?null:b.getString("main_tab"))','out.putString("main_tab",selectedTab.name())','if(next==selectedTab)return','else super.onBackPressed()'):
            self.assertIn(marker,s)
        for forbidden in ('root.addView(nav,','BrandUi.navigationButton(','addNavigation(root)'):
            self.assertNotIn(forbidden,s)
        nav=s.split('private void buildBottomNavigation(',1)[1].split('private void selectTab(',1)[0]
        for marker in ('MainTab[] tabs={MainTab.HOME,MainTab.ACTIVITY,MainTab.SETTINGS}','button(bar,getString(labels[i]),()->selectTab(target),0,false)','new LinearLayout.LayoutParams(0,-2,1f)','b.setSelected(i==selected)'):
            self.assertIn(marker,nav)
        self.assertIn('BUTTON_MIN_HEIGHT_DP = 52',source('BrandUi'))
        ids={x.get('name') for x in ET.parse(RES/'values/ids.xml').getroot()}
        strings={x.get('name'):x.text for x in ET.parse(RES/'values/strings.xml').getroot()}
        for tab,resource,label in (('HOME','ui_scroll','Accueil'),('PROTECTION','ui_scroll_protection','Protection'),('ACTIVITY','ui_scroll_activity','Activité'),('SETTINGS','ui_scroll_settings','Réglages')):
            self.assertIn(resource,ids);self.assertIn('MainTab.'+tab+',R.id.'+resource,s)
            self.assertEqual(strings['ui_tab_'+tab.lower()],label)
        self.assertIn('scroll.setId(id)',s)
        self.assertIn('host.addView(scroll,new FrameLayout.LayoutParams(-1,-1))',s)

    def test_tab_departure_invalidates_async_deliveries(self):
        s=source('MainActivity');select=s.split('private void selectTab(',1)[1].split('void onBackPressed()',1)[0]
        for marker in ('if(selectedTab==MainTab.PROTECTION){appsRequest++;invalidateSecurityDelivery();}','if(selectedTab==MainTab.ACTIVITY)diagnosticRequest++;','if(selectedTab==MainTab.HOME||selectedTab==MainTab.SETTINGS)installRequest++;'):
            self.assertIn(marker,select)
        self.assertIn('protected final void invalidateSecurityDelivery(){permissionsRequest++;if(permissionsWorker!=null){permissionsWorker.interrupt();permissionsWorker=null;}}',source('SecurityDiagnosticActivity'))
        self.assertIn('if(request!=installRequest)return;',s)
        self.assertIn('if(!resumed||selectedTab!=MainTab.PROTECTION)return;',s)
        self.assertIn('if(selectedTab!=MainTab.ACTIVITY)return;',s)

    def test_shared_actions_and_real_values_in_multiple_tabs(self):
        s=source('MainActivity')
        self.assertEqual(s.count('this::primaryAction'),2)
        self.assertEqual(s.count('this::installUpdate'),2)
        for marker in ('setIfChanged(protectionTitle,title)','setIfChanged(protectionDetail,description)','setIfChanged(protectionSecurity,actualSecurity.homeProtectionText(full&&choiceView.stable&&!securityPending&&!securityWriteFailed&&!securityBusy))','protectionException.setVisibility(exceptionVisibility)','setIfChanged(protectionToggle,displayedAction)','setIfChanged(activityCount,blocked<0?getString(R.string.ui_count_missing):getString(R.string.ui_count_value,blocked))','setIfChanged(activityScope,blocked<0?R.string.ui_no_tunnel:active?R.string.ui_current_tunnel:R.string.ui_last_tunnel)','settingsInstall.setVisibility(visibility)','updateInstallControl(install);updateInstallControl(settingsInstall)','if(checkingInstall)return;'):
            self.assertIn(marker,s)
        self.assertEqual(s.count('activityStats.passiveTotals()'),1)
        self.assertNotIn('activityStats.blockedForUi()',s)
        self.assertEqual(s.count('Updates.verifiedUri(app)'),1)

    def test_ready_only_mint_and_noncolor_state(self):
        s=source('MainActivity')
        for marker in ('HomeUiState.resolve(active,recovering,tcp,!error.isEmpty(),DnsVpn.dnsOutage)','boolean full=state.full()','both?R.color.pepouze_primarycontainer:R.color.pepouze_surface','switch(state.displayTone(coverage))','case DNS_OUTAGE: title=R.string.dns_outage','case DNS_OUTAGE_UDP_ONLY: title=R.string.dns_outage_udp_only','case DEGRADED: title=R.string.tcp_degraded','case INCIDENT: title=R.string.error_title','case TRANSITION: title=R.string.ui_filters_checking','setIfChanged(status,title)'):
            self.assertIn(marker,s)
    def test_master_v1_registry(self):
        with (ROOT/'docs/codex/CONFORMITE-V1.0.tsv').open(encoding='utf-8',newline='') as f:
            entries=list(csv.DictReader(f,delimiter='\t'))
        self.assertEqual([x['id'] for x in entries],[f'Q{i:02}' for i in range(1,95)]+[f'A{i:02}' for i in range(1,19)])
        for entry in entries:
            self.assertTrue(entry['decision_validee'] and entry['preuve_source_21f39_ou_ecart'])
            self.assertIn(entry['statut_21f39'],'PMEV')
            self.assertIn(entry['statut_21f40'],'PMEV')
        self.assertIn('CAHIER-DES-CHARGES-V1.0.md',(ROOT/'AGENTS.md').read_text())
        self.assertIn('CAHIER-DES-CHARGES-V1.0.md',(ROOT/'docs/codex/FEUILLE-DE-ROUTE.md').read_text())

    def test_master_v1_full_state_and_public_exception_scope(self):
        strings={x.get('name'):x.text for x in ET.parse(RES/'values/strings.xml').getroot() if x.tag=='string'}
        self.assertEqual(strings['ui_filters_active'],'Pépouz’ vous protège')
        self.assertIn('Cette exception ne modifie pas les règles de sécurité',strings['ui_protection_domains_help'])
        s=source('MainActivity')
        self.assertEqual(s.count('R.string.ui_filters_active'),1)
        self.assertIn('case BOTH:title=R.string.ui_filters_active;description=R.string.ui_protection_normal;break;',s)
        self.assertIn('int layerVisibility=View.GONE;',s)
        self.assertIn('else if(both&&excludedApps)description=R.string.brand_active_detail;',s)
        self.assertIn('boolean excludedApps=DnsVpn.excludedAppsApplied;',s)
        vpn=source('DnsVpn')
        self.assertLess(vpn.index('b.addDisallowedApplication(pkg);userExclusion=true;'),vpn.index('tun=b.establish()'))
        self.assertLess(vpn.index('tun=b.establish()'),vpn.index('excludedAppsApplied=userExclusion;'))
        self.assertLess(vpn.index('excludedAppsApplied=userExclusion;'),vpn.index('recovering=false;active=true;'))
        self.assertIn('active=false;dnsOutage=false;resolver=null;excludedAppsApplied=false;',vpn)
        for view in ('securityStatus','homeAdvertisingStatus'):
            self.assertIn(f'{view}.setVisibility(layerVisibility)',s)

    def test_semantic_status_contrasts(self):
        expected={'warning_ink','warning_fill','info_ink','info_fill','error_fill'}
        for folder in ('values','values-night'):
            brand={x.get('name'):x.text for x in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            status={x.get('name').removeprefix('pepouze_status_'):x.text for x in ET.parse(ROOT/'docs/branding/V2.8/legacy-android-res'/folder/'pepouze_status_colors.xml').getroot()}
            self.assertEqual(set(status),expected)
            active={x.get('name').removeprefix('pepouze_status_'):x.text for x in ET.parse(RES/folder/'pepouze_status_colors.xml').getroot()}
            self.assertEqual(active,{'info_ink':status['info_ink']})
            for name in ('warning','info','error'):
                ink=brand['pepouze_error'] if name=='error' else status[name+'_ink']
                for bg in (status[name+'_fill'],brand['pepouze_surface']):
                    self.assertGreaterEqual(contrast(ink,bg),4.5,(folder,name,ink,bg))
    def test_status_vectors_preserve_official_expression(self):
        ns='{http://schemas.android.com/apk/res/android}'
        svg_ns='{http://www.w3.org/2000/svg}'
        for role,original,ink in (('warning','pause','pepouze_status_warning_ink'),('info','pause','pepouze_status_info_ink'),('error','error','pepouze_error')):
            vector=ET.parse(ROOT/'docs/branding/V2.8/legacy-android-res/drawable'/('pepouze_status_'+role+'.xml')).getroot()
            self.assertEqual(vector.tag,'vector')
            self.assertEqual(vector.get(ns+'viewportWidth'),'128')
            self.assertEqual(vector.get(ns+'viewportHeight'),'128')
            self.assertEqual(vector.get(ns+'width'),'64dp')
            self.assertEqual(vector.get(ns+'height'),'64dp')
            paths=vector.findall('path')
            official=ET.parse(ROOT/'docs/branding/06-illustrations'/('mascotte-'+original+'.svg')).getroot().findall(svg_ns+'path')
            self.assertEqual(len(paths),len(official)+1)
            self.assertEqual(paths[0].get(ns+'fillColor'),'@color/pepouze_status_'+role+'_fill')
            for actual,ref in zip(paths[1:],official):
                for v,s in (('pathData','d'),('strokeWidth','stroke-width'),('strokeLineCap','stroke-linecap'),('strokeLineJoin','stroke-linejoin')):
                    self.assertEqual(actual.get(ns+v),ref.get(s))
                self.assertEqual(actual.get(ns+'strokeColor'),'@color/'+ink)
                self.assertEqual(actual.get(ns+'fillColor'),'#00000000')
    def test_legacy_brand_resources_archived_not_packaged(self):
        import hashlib, json
        archive=ROOT/'docs/branding/V2.8/legacy-android-res'
        manifest=json.loads((archive/'SHA256.json').read_text())
        self.assertEqual(len(manifest),13)
        self.assertEqual(sum(Path(rel).parent.name.startswith("drawable") for rel in manifest),11)
        names={Path(rel).stem for rel in manifest}
        for rel,digest in manifest.items():
            self.assertEqual(hashlib.sha256((archive/rel).read_bytes()).hexdigest(),digest)
        for p in RES.rglob('*'):
            if p.is_file() and p.parent.name.startswith('drawable'):
                self.assertNotIn(p.stem,names)
        for p in (ROOT/'app/src/main').rglob('*'):
            if p.is_file() and p.suffix in ('.java','.xml'):
                for name in names:
                    self.assertNotRegex(p.read_text(),r'(?:@drawable/|R\.drawable\.)'+name+r'\b')
    def test_active_brand_spec_has_no_superseded_asset_directive(self):
        spec=(ROOT/'docs/ui-ux/SPECIFICATION.md').read_text()
        self.assertIn('Branding V2.8',spec)
        self.assertIn('pepouz_active.xml',spec)
        self.assertNotIn('Réutiliser `pepouze_happy.png`',spec)
        self.assertNotIn('Gris neutre à l’arrêt volontaire : recommandation distincte à confirmer',spec)
    def test_visage_state_contrasts_both_themes(self):
        for folder in ('values','values-night'):
            c={x.get('name'):x.text for x in ET.parse(RES/folder/'visage_colors.xml').getroot()}
            for state in ('active','limited','error','paused','starting','check'):
                self.assertGreaterEqual(contrast(c[f'visage_{state}_ink'],c[f'visage_{state}_bg']),4.5,(folder,state))
    def test_main_action_repaints_with_its_enabled_state(self):
        s=source('MainActivity')
        self.assertIn('if(repaint||toggle.isEnabled()!=ready){toggle.setEnabled(ready);BrandUi.paint(toggle,',s)
        self.assertEqual(s.count('toggle.setEnabled('),1)
        self.assertIn('b.setTextColor(enabled ? ink : bg);',source('BrandUi'))
    def test_settings_switches_only_request_and_show_observed_state(self):
        s=source('MainActivity')
        self.assertIn('control.setOnClickListener(v->request.accept(control.isChecked()))',s)
        self.assertNotIn('setOnCheckedChangeListener',s)
        self.assertIn('renderSettingsChoices(choiceView,advertisingMessage,securityMessage);',s)
        self.assertIn('settingsAds.setEnabled(idle);settingsThreats.setEnabled(idle);',s)
    def test_status_tone_rendering(self):
        s=source('MainActivity')
        for role,ink,drawable in (('ACTIVE','pepouze_onprimarycontainer','pepouz_active'),('WARNING','pepouz_status_warning_text','pepouz_warning'),('ERROR','pepouze_error','pepouz_error'),('INFO','pepouze_status_info_ink','pepouz_initializing'),('PAUSED','pepouze_onsurface','pepouz_disabled')):
            self.assertIn(f'case {role}: fg=R.color.{ink};mascotId=R.drawable.{drawable};break;',s)
        look=source('VisageLook')
        for tone,face in (('ACTIVE','ACTIVE'),('WARNING','LIMITED'),('ERROR','ERROR'),('PAUSED','PAUSED')):
            self.assertIn(f'case {tone}:return {face};',look)
        self.assertIn('switch(state.displayTone(coverage))',look)
        self.assertIn('look=VisageLook.of(state,coverage);',s)
        self.assertIn('setIfChanged(statusDetail,description)',s)
    def test_v28_status_and_dual_card_lifecycle(self):
        s=source('MainActivity')
        for marker in ('protectionMascot.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO)',
                       'protectionMascot.setImageResource(mascotId)',
                       'protectionMascot.setImageDrawable(null)',
                       'protectionCard.setSurfaceColor(bg)',
                       'protectionTitle.setTextColor(getColor(fg))',
                       'protectionDetail.setTextColor(detailColor)'):
            self.assertIn(marker,s)
        self.assertNotIn('R.drawable.pepouz_unknown',s) # reserved, no invented engine state
        self.assertNotIn('R.drawable.pepouze_logo',s)
        for folder in ('values','values-night'):
            colors={n.get('name'):n.text for p in (RES/folder).glob('*colors.xml') for n in ET.parse(p).getroot() if n.tag=='color'}
            for fg,bg in (('pepouz_status_warning_text','pepouze_surface'),('pepouze_status_info_ink','pepouze_surface'),('pepouze_error','pepouze_surface'),('pepouze_onsurface','pepouze_surface'),('pepouze_onprimarycontainer','pepouze_primarycontainer')):
                self.assertGreaterEqual(contrast(colors[fg],colors[bg]),4.5,(folder,fg,bg))
    def test_v28_assets_byte_exact_and_mapping(self):
        import hashlib, json
        locked=json.loads((ROOT/'docs/branding/V2.8/ressources-verrouillees.json').read_text())
        files={k.removeprefix('overlay/'):v for k,v in locked.items() if k.startswith('overlay/')}
        self.assertEqual(len(files),29)
        palette_pins=json.loads((ROOT/'docs/branding/V3-VISAGE/palette-sha256.json').read_text())
        self.assertEqual(set(palette_pins),{'app/src/main/res/values/pepouze_colors.xml','app/src/main/res/values-night/pepouze_colors.xml'})
        for name,digest in files.items():
            digest=palette_pins.get(name,digest)
            data=(ROOT/name).read_bytes()
            if name=='app/src/main/res/drawable/pepouz_initializing.xml':
                # Explicit PO decision, the smile is the sole permitted change.
                old=b'M51 72 H77'
                new=b'M51 69 Q64 83 77 69'
                self.assertEqual(data.count(new),1)
                self.assertNotIn(old,data)
                data=data.replace(new,old)
            self.assertEqual(hashlib.sha256(data).hexdigest(),digest,name)
        states=json.loads((ROOT/'docs/branding/V2.8/correspondances.json').read_text())['states']
        self.assertEqual(states,{'ACTIVE':'active','PAUSED':'disabled','STARTING':'initializing','RECONNECTING':'initializing','TRANSITION':'initializing','DEGRADED':'warning','DNS_OUTAGE':'warning','DNS_OUTAGE_UDP_ONLY':'warning','INCIDENT':'error'})
    def test_home_essential_order_and_advanced_actions(self):
        s=source('MainActivity')
        home=s.split('setContentView(root);',1)[1].split('BrandUi.heading(protection,R.string.ui_tab_protection)',1)[0]
        markers=('hero=BrandUi.card(l,','hero.addView(status)','hero.addView(securityStatus)','hero.addView(homeAdvertisingStatus)','hero.addView(counterRow)','toggle=button(hero,','l.addView(exceptionStatus)','install=button(l,')
        positions=[home.index(m) for m in markers]
        self.assertEqual(positions,sorted(positions))
        for forbidden in ('BrandUi.shortcuts(', 'ui_home_shortcuts','ui_blocked_label','ui_home_no_history','brand_version','brand_slogan'):
            self.assertNotIn(forbidden,home)
        self.assertIn('advancedSettings=new BrandUi.Section(preferences,R.string.ui_advanced_settings',s)
        self.assertIn('button(preferences,getString(R.string.ui_advanced_protection),()->selectTab(MainTab.PROTECTION)',s)
        self.assertIn('MainTab[] tabs={MainTab.HOME,MainTab.ACTIVITY,MainTab.SETTINGS}',s)
        for action in ('this::deviceSecurity','this::exceptions','this::diagnostic','this::openTests'):
            self.assertIn(action,s)
        opener=s.split('private void openTests(',1)[1].split('private LinearLayout page(',1)[0]
        self.assertIn('selectedTab!=MainTab.ACTIVITY',opener)
        self.assertIn('startActivity(new Intent(this,TestCenterActivity.class))',opener)
        self.assertEqual(s.count('startActivity(new Intent(this,TestCenterActivity.class))'),1)
        self.assertIn('R.drawable.ic_pepouze_tests',s)
    def test_home_shortcut_grid_adaptive_native(self):
        s=source('BrandUi').split('static void shortcuts(',1)[1].split('static Button navigationButton(',1)[0]
        for marker in ('labels.length!=4','icons.length!=4','actions.length!=4','config.screenWidthDp>=360&&config.fontScale<1.3f?2:1','i+=columns','button(row,c.getString(labels[index]),actions[index],0,false)','b.setMinHeight(dp(c,80))','b.setMinimumHeight(dp(c,80))','b.setCompoundDrawablesRelativeWithIntrinsicBounds(0,icons[index],0,0)','new LinearLayout.LayoutParams(0,-2,1f)','rowParams.bottomMargin=dp(c,CARD_GAP_DP)'):
            self.assertIn(marker,s)
        self.assertNotIn('setMaxLines(',s)
        self.assertNotIn('setSingleLine(true)',s)
    def test_activity_history_notice_without_collection(self):
        strings={n.get('name'):n.text for n in ET.parse(RES/'values/strings.xml').getroot() if n.tag=='string'}
        self.assertEqual(strings['ui_home_no_history'],'Aucun historique de navigation conservé. Les compteurs de session sont distincts du total publicitaire cumulé.')
        s=source('MainActivity')
        self.assertIn('protectionHelp(activityStats,R.string.ui_home_no_history)',s)
        self.assertEqual(s.count('activityStats.passiveTotals()'),1)
        self.assertNotIn('activityStats.blockedForUi()',s)
    def test_activity_counter_and_accessible_limits(self):
        s=source('MainActivity')
        for marker in ('R.string.ui_blocked_label','long blocked=session==null?-1:session.blocked','R.string.ui_count_value','R.string.ui_current_tunnel:R.string.ui_last_tunnel','R.string.ui_no_tunnel','R.string.ui_count_missing','protectionHelp(vpnDetails.body,R.string.brand_limits)','if(blocked!=lastBlocked)'):
            self.assertIn(marker,s)
        self.assertNotIn('new Random(',s)
    def test_lifetime_advertising_counter_on_home(self):
        s=source('MainActivity')
        strings={n.get('name'):n.text for n in ET.parse(RES/'values/strings.xml').getroot() if n.tag=='string'}
        for marker in ('homeAdvertisingCount=new AdaptiveCounterView(this,true)', 'counterRow.addView(homeAdvertisingCount,', 'hero.addView(counterRow)', 'AdvertisingCounter counter=((PepouzeApp)getApplication()).advertisingCounter()', 'long lifetimeAdvertising=counter.total()',
                       'if(lifetimeAdvertising!=lastAdvertisingCount)',
                       'homeAdvertisingCount.show(lifetimeAdvertising)',
                       'R.string.ui_lifetime_title',
                       'protectionHelp(countingNotes,R.string.ui_lifetime_advertising_help)',
                       'activityStats.addView(lifetimeAdvertisingWarning)',
                       'counter.storageHealthy()?View.GONE:View.VISIBLE',
                       'R.string.ui_lifetime_advertising_unavailable:R.string.ui_lifetime_advertising_save_failed'):
            self.assertIn(marker,s)
        self.assertIn('requêtes publicitaires et de suivi bloquées',strings['ui_lifetime_advertising_count'])
        self.assertIn('Il ne mesure pas les publicités retirées',strings['ui_lifetime_advertising_help'])
        self.assertIn('hors menaces de sécurité',strings['ui_lifetime_advertising_help'])
        self.assertNotIn('homeAdvertisingCount.setAccessibilityLiveRegion',s)
    def test_adaptive_counter_preserves_exact_accessibility_and_signed_diagnostic(self):
        main=source('MainActivity')
        view=source('AdaptiveCounterView')
        for marker in ('homeAdvertisingCount=new AdaptiveCounterView(this,true)',
                       'activityLifetime=new AdaptiveCounterView(this,false)',
                       'activityLifetime.show(lifetimeAdvertising)',
                       'actualSecurity.advertisingManifest',
                       'R.string.filters_signed_valid',
                       'if(!view.actual.loaded)'):
            self.assertIn(marker,main)
        for marker in ('setContentDescription(exact)','CounterDisplay.exact',
                       'MeasureSpec.getSize','TypedValue.COMPLEX_UNIT_SP','if(!fitted&&allowCompact',
                       'super.onMeasure(widthSpec,heightSpec)'):
            self.assertIn(marker,view)
        self.assertNotIn('setEllipsize',view)
        self.assertNotIn('setSingleLine',view)

    def test_activity_counter_scope_tracks_established_tunnel(self):
        s=source('MainActivity');vpn=source('DnsVpn');stats=source('NetworkDiagnostics')
        self.assertIn('static volatile NetworkDiagnostics diagnostics=new NetworkDiagnostics()',vpn)
        self.assertLess(vpn.index('tun=b.establish()'),vpn.index('NetworkDiagnostics.forTunnel(((PepouzeApp)getApplication()).advertisingCounter())'))
        self.assertIn('NetworkDiagnostics activityStats=DnsVpn.diagnostics;',s)
        self.assertIn('blocked<0?getString(R.string.ui_count_missing)',s)
        self.assertIn('blocked<0?R.string.ui_no_tunnel:active?',s)
        self.assertIn('long blockedForUi(){return tunnel?blocked():-1;}',stats)
        self.assertIn('setIfChanged(activityScope,blocked<0?R.string.ui_no_tunnel:active?R.string.ui_current_tunnel:R.string.ui_last_tunnel)',s)

    def test_activity_diagnostic_has_summary_and_explicit_copy(self):
        s=source('MainActivity')
        method=s.split('private void diagnostic()',1)[1].split('private void openSecurityExceptions()',1)[0]
        for marker in ('NetworkDiagnostics stats=DnsVpn.diagnostics','hasTunnel?stats.snapshot():null',
                       'snap==null?R.string.ui_no_tunnel', 'snap.completed(),snap.blocked(),snap.failed()',
                       'if(snap!=null)', 'R.string.ui_diagnostic_privacy',
                       'new BrandUi.Section(body,R.string.ui_diagnostic_details,0)',
                       'setNeutralButton(R.string.ui_diagnostic_copy', 'PrivacyUi.copySensitive'):
            self.assertIn(marker,method)
        self.assertNotIn('new Thread',method.split('private void showDiagnostic(',1)[1])
        self.assertIn('this::openTests',s)

    def test_notification_prompt_not_on_launch(self):
        s=source('MainActivity');create=s.split('void onCreate(Bundle b)',1)[1].split('void onSaveInstanceState',1)[0]
        self.assertNotIn('requestPermissions(',create)
        self.assertNotIn('maybeAskNotifications()',create)
        self.assertIn('maybeAskNotifications();',s.split('private void startVpn()',1)[1].split('private void maybeAskNotifications()',1)[0])
        self.assertIn('!prefs.getBoolean("notifications_prompted",false)',s)
        self.assertLess(s.index('putBoolean("notifications_prompted",true)'),s.index('requestPermissions('))
    def test_advanced_tests_and_export(self):
        s=source('TestCenterActivity')
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertEqual(create.count('=primary(l,'),1)
        self.assertEqual(create.count('=button(l,'),1)
        self.assertIn('run=primary(l,getString(R.string.ui_run_tests),this::start)',create)
        self.assertIn('save=button(l,getString(R.string.ui_export_test_report),this::chooseSimpleExport)',create)
        for marker in ('new BrandUi.Section','new Spinner(','new CheckBox(','new EditText(','this::chooseExport'):
            self.assertNotIn(marker,create)
        for marker in ('SelfTest.network(r,Net::resolve,SystemClock::elapsedRealtime,consent)','CyberSelfTest.run(getCacheDir().toPath())','r.merge(cyber)','UnifiedAudit.complete(completed)'):
            self.assertIn(marker,s)

    def test_system_font_and_button_outline(self):
        s=source('BrandUi')
        for marker in ('c.getResources().getFont(R.font.gabarito)','b.setLetterSpacing(0f)','if (destructive) normal.setStroke(dp(c, 1), c.getColor(R.color.pepouze_error))','b.setCompoundDrawableTintList(b.getTextColors())'):
            self.assertIn(marker,s)
        # Only the approved open-licence family, byte for byte, with its licence.
        import hashlib
        pins={'gabarito_400.ttf': '1a6e4b5d7c1931d6f8c830176609580cc272c30ae6b575bc3014c12779cd2d4d', 'gabarito_600.ttf': 'c21ba6c8e0c21d54dbdbd7c99f8910df2df32024e4180361410dd49e1b04cc9d', 'gabarito_700.ttf': 'b243d42d60ac7279160cff0ed7fe5771946d2851fc8e95a9af1c15aaa9d8e2cb'}
        self.assertEqual({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in RES.rglob('*.ttf')},pins)
        self.assertIn('SIL OPEN FONT LICENSE Version 1.1',(RES/'raw/gabarito_ofl.txt').read_text())
        self.assertIn('R.raw.gabarito_ofl',source('MainActivity'))
        self.assertFalse(any(RES.rglob('*.otf')))
    def test_exception_field_label_and_privacy(self):
        s=source('MainActivity').split('private void exceptions()',1)[1].split('private void appExceptions()',1)[0]
        for marker in ('label.setLabelFor(e.getId())','R.string.ui_domain_help','TYPE_TEXT_FLAG_NO_SUGGESTIONS','PrivacyUi.privateInput(e)','R.string.ui_domain_hint'):
            self.assertIn(marker,s)

    def test_domain_validation_keeps_dialog_open(self):
        s=source('MainActivity').split('private void exceptions()',1)[1].split('private void appExceptions()',1)[0]
        self.assertIn('ExceptionInput.validate(raw)',s)
        self.assertLess(s.index('e.setError('),s.index('Rules.saveExceptions(app,raw)'))
        self.assertIn('setPositiveButton("Enregistrer",null)',s)
        self.assertIn('R.string.ui_exceptions_pending',s)
    def test_destructive_report_actions_confirmed(self):
        s=source('TestCenterActivity')
        self.assertNotIn('this::confirmClearEndurance',s)
        for marker in ('if(endurance().hasReport())','R.string.ui_replace_report_detail','R.string.ui_clear_report_detail','setPositiveButton("Effacer",(d,w)->{if(endurance().isBusy())'):
            self.assertIn(marker,s)
    def test_scroll_state_has_stable_id(self):
        self.assertIn('scroll.setId(R.id.ui_scroll)',source('BrandUi'))
        self.assertIsNotNone(ET.parse(RES/'values/ids.xml').getroot().find("item[@type='id'][@name='ui_scroll']"))

    def test_spinner_choices_wrap_and_keep_native_semantics(self):
        s=source('TestCenterActivity')
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertNotIn('new Spinner(',create)
        self.assertNotIn('choiceAdapter()',create)
        self.assertIn('Non vérifié automatiquement',s)

    def test_individual_exception_editor_preserves_draft_and_privacy(self):
        s=source('MainActivity').split('private void exceptions()',1)[1].split('private void legacyExceptions(',1)[0]
        for marker in ('ExceptionInput.Draft.listEligible(saved)','legacyExceptions(restore)','PrivacyUi.privateInput(input)','label.setLabelFor(input.getId())','list.setSaveEnabled(false)','draft.add(input.getText().toString())','draft.remove(draftIndex)','R.string.ui_domain_remove_title','R.string.ui_domain_finish_input','R.string.ui_domain_apply','ExceptionInput.validate(raw)','applyExceptions(dialog,raw)'):
            self.assertIn(marker,s)
        self.assertNotIn('Rules.saveExceptions',s)
        self.assertLess(s.index('ExceptionInput.validate(raw)'),s.index('applyExceptions(dialog,raw)'))

    def test_exception_discard_guard(self):
        s=source('MainActivity')
        self.assertIn('guardExceptionDismiss(dialog,()->!draft.raw().equals(saved)||input.getText().length()!=0)',s)
        self.assertIn('guardExceptionDismiss(dialog,()->!saved.equals(e.getText().toString()))',s)
        guard=s.split('private void guardExceptionDismiss(',1)[1].split('private void applyExceptions(',1)[0]
        for marker in ('setCanceledOnTouchOutside(false)','setCancelable(false)','BUTTON_NEGATIVE','KEYCODE_BACK','if(!dirty.getAsBoolean())','ui_domain_keep_editing','ui_domain_discard'):
            self.assertIn(marker,guard)
        self.assertNotIn('Rules.saveExceptions',guard)
        self.assertNotIn('Bundle(',guard)

    def test_domain_edit_bound(self):
        s=source('MainActivity').split('private void exceptions()',1)[1].split('private void appExceptions()',1)[0]
        self.assertIn('ExceptionInput.acceptsEdit',s)
        self.assertIn('return dest.subSequence(dstart,dend)',s)
        self.assertLess(s.index('ExceptionInput.validate(raw)'),s.index('Rules.saveExceptions(app,raw)'))
    def test_app_inventory_background(self):
        s=source('MainActivity').split('private void appExceptions()',1)[1].split('private void showAppExceptions',1)[0]
        self.assertLess(s.index('new Thread('),s.index('queryIntentActivities'))
        self.assertLess(s.index('runOnUiThread'),s.index('showAppExceptions('))
        for marker in ('if(!appsButton.isEnabled())return','if(!resumed)return','if(isFinishing()||isDestroyed())return','byPackage.containsKey(pkg)','request!=appsRequest||selectedTab!=MainTab.PROTECTION'):
            self.assertIn(marker,s)
    def test_saved_exclusions_remain_visible(self):
        s=source('MainActivity')
        self.assertIn('AppExclusionList.build(byPackage,chosen',s)
        self.assertIn('java.util.Set<String> chosen=choices.selected',s)
        self.assertIn('R.string.ui_apps_reload_failed',s)
    def test_whole_app_exclusion_requires_confirmation_for_additions(self):
        s=source('MainActivity').split('private void showAppExceptions(',1)[1].split('private void updateInstallControls()',1)[0]
        self.assertIn('if(!previous.containsAll(snapshot))',s)
        self.assertIn('new java.util.HashSet<>(chosen)',s)
        self.assertIn('setMessage(R.string.ui_protection_apps_help).setNegativeButton(android.R.string.cancel,null)',s)
        self.assertIn('(dialog,which)->saveAppExceptions(previous,snapshot)',s)
        self.assertIn('}else saveAppExceptions(previous,snapshot);',s)
        self.assertEqual(s.count('AppExclusions.save(app,expected,chosen)'),1)

    def test_app_exclusion_write_checked_before_reload(self):
        s=source('MainActivity').split('private void saveAppExceptions(',1)[1].split('private void updateInstallControls()',1)[0]
        self.assertIn('APP_EXCLUSION_BUSY.compareAndSet(false,true)',s)
        adapter=source("AppExclusions")
        self.assertIn('storage.write(value)',adapter)
        self.assertLess(adapter.index('remove("excluded_apps").commit()'),adapter.index('return storage.write(value)'))
        self.assertIn('getNoBackupFilesDir()',adapter)
        storage=source("AppExclusionFile")
        self.assertIn("StandardCopyOption.ATOMIC_MOVE",storage)
        self.assertLess(storage.index("file.getFD().sync()"),storage.index("publisher.publish(temp,path)"))
        self.assertIn("if(writer.write(next)){confirmed=next;return true;}",source("AppExclusionStore"))
        self.assertIn('AppExclusions.current(this)',source("DnsVpn"))
        self.assertIn('AppExclusions.current(this).size()',source("TestCenterActivity"))
        vpn=source("DnsVpn")
        self.assertLess(vpn.index('tun=b.establish()'),vpn.index('appliedAppExclusions=java.util.Collections.unmodifiableSet(applied)'))
        self.assertIn('!AppExclusions.current(this).equals(DnsVpn.appliedAppExclusions)',source("MainActivity"))
        self.assertIn('if(persisted&&(DnsVpn.active||DnsVpn.recovering))',s)
        self.assertLess(s.index('AppExclusions.save('),s.index('startForegroundService'))
        self.assertIn('if(!persisted)Toast.makeText(this,R.string.ui_apps_write_failed',s)

    def test_install_permission_explicit(self):
        s=source('MainActivity').split('private void installUpdate()',1)[1]
        self.assertIn('R.string.ui_install_permission_title',s)
        self.assertIn('if(request!=installRequest)return',s)
        self.assertIn('ActivityNotFoundException|SecurityException',s)
        self.assertIn('setPositiveButton(R.string.ui_install_open_settings',s)

    def test_report_preparation_off_main_thread(self):
        s=source('TestCenterActivity')
        prepare=s.split('private void prepareReport(',1)[1].split('private void deliverReport(',1)[0]
        capture,worker=prepare.split('new Thread(',1)
        for marker in ('probe().report()', 'getApplicationContext()'):
            self.assertIn(marker,capture)
            self.assertNotIn(marker,worker)
        self.assertIn('String text=report(app,',worker)
        self.assertLess(worker.index('String text=report(app,'),worker.index('runOnUiThread('))
        self.assertLess(worker.index('AuditExport.prepare(action,text,structured)'),worker.index('runOnUiThread('))
        report=s.split('private static String report(',1)[1].split('void onActivityResult',1)[0]
        for marker in ('memorySnapshot()', 'memoryDetails(memory)', 'memory.getMemoryStat("summary.total-pss")', 'enduranceProbe().report()', 'connectivity(app)', 'battery(app)'):
            self.assertIn(marker,report)
        for marker in ('notes.getText()', 'manual[i]', 'probe().report()'):
            self.assertNotIn(marker,report)

    def test_report_preparation_lifecycle_and_concurrency(self):
        s=source('TestCenterActivity')
        prepare=s.split('private void prepareReport(',1)[1].split('private void deliverReport(',1)[0]
        for marker in ('!resumed||running||preparingReport||pendingExport!=null', 'REPORT_PREPARATION.compareAndSet(false,true)', 'finally{REPORT_PREPARATION.set(false);}', 'isFinishing()||isDestroyed()', '!resumed||token!=reportGeneration', 'if(output==null)', 'updateReportButtons()'):
            self.assertIn(marker,prepare)
        self.assertLess(prepare.index('!resumed||token!=reportGeneration'),prepare.index('deliverReport(action,output)'))
        self.assertIn('onPause(){resumed=false;reportGeneration++;',s)
        self.assertIn('if(running||preparingReport)return;',s)
        self.assertIn('this::chooseSimpleExport',s)
        chooser=s.split('private void chooseSimpleExport()',1)[1].split('private void chooseExport()',1)[0]
        for marker in ('if(operationBlocked())return;', 'Partager le texte', 'Copier le texte', 'Enregistrer un TXT', 'Enregistrer un ZIP', 'prepareReport(new int[]{1,0,2,5}[i])'):
            self.assertIn(marker,chooser)
        self.assertIn('commitExport(action,output)',s)
        self.assertIn('openInputStream(destination)',s)
        self.assertNotIn('this::chooseExport',s)

    def test_diagnostic_result_invalidated_on_pause(self):
        s=source('MainActivity')
        pause=s.split('void onPause()',1)[1].split('}',1)[0]
        diagnostic=s.split('private void diagnostic()',1)[1].split('private void showDiagnostic(',1)[0]
        self.assertIn('diagnosticRequest++',pause)
        self.assertIn('if(!resumed||!diagnosticButton.isEnabled())return',diagnostic)
        self.assertIn('final long request=++diagnosticRequest',diagnostic)
        self.assertIn('if(resumed&&request==diagnosticRequest&&selectedTab==MainTab.ACTIVITY)showDiagnostic',diagnostic)

    def test_pending_export_button_state(self):
        s=source('TestCenterActivity')
        state=s.split('private void updateReportButtons()',1)[1].split('}',1)[0]
        self.assertIn('pendingExport==null',state)
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertLess(create.index('pendingExport=draft.pending'),create.index('updateReportButtons()'))
        deliver=s.split('private void deliverReport(',1)[1].split('private static String report(',1)[0]
        self.assertIn('pendingExport=output.bytes;updateReportButtons();',deliver)
        self.assertIn('pendingExport=null;updateReportButtons();',deliver)
        result=s.split('void onActivityResult(',1)[1].split('void onResume()',1)[0]
        self.assertIn('pendingExport=null;updateReportButtons();',result)
        self.assertLess(result.index('updateReportButtons()'),result.index('if(code!=RESULT_OK)return'))

    def test_export_preview_and_binary_contract(self):
        s=source('TestCenterActivity')
        preview=s.split('private void deliverReport(',1)[1].split('private void commitExport(',1)[0]
        self.assertIn('setPositiveButton(',preview)
        self.assertIn('commitExport(action,output)',preview)
        self.assertNotIn('ACTION_CREATE_DOCUMENT',preview)
        for marker in ('completedReport=draft.completed','cancelled?null:r','REPORT_IO.exportBytes(value,','setType(output.mime)','if(previewDialog!=null)previewDialog.dismiss()'):
            self.assertIn(marker,s)

    def test_audit_rotation_retains_measurement_context(self):
        s=source('TestCenterActivity')
        retain=s.split('Object onRetainNonConfigurationInstance()',1)[1].split('private int dp',1)[0]
        for marker in ('startStats,startSnapshot,startAt,startBattery','completedOrInterrupted()'):
            self.assertIn(marker,retain)
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        for marker in ('startStats=draft.stats','startSnapshot=draft.snapshot','startAt=draft.at','startBattery=draft.battery','else {captureBaseline();'):
            self.assertIn(marker,create)
        self.assertEqual(create.count('captureBaseline()'),1)

    def test_audit_process_death_requires_new_consent(self):
        s=source('TestCenterActivity')
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertIn('getLastNonConfigurationInstance()',create)
        self.assertIn('R.string.ui_audit_restore_lost',create)
        self.assertIn("Relancez les tests", ET.parse(RES/'values/strings.xml').getroot().find("string[@name='ui_audit_restore_lost']").text)
        self.assertNotIn('putString(',s)
        self.assertNotIn('putByteArray(',s)
        self.assertIn('boolean consent=true;',s)
        self.assertIn('text(l,getString(R.string.ui_tests_intro),16)',create)
        intro=ET.parse(RES/'values/strings.xml').getroot().find("string[@name='ui_tests_intro']").text
        for fragment in ('example.com','En lançant les tests, vous autorisez','Cloudflare, Google et CleanBrowsing','hors du tunnel VPN','Aucun rapport n’est envoyé automatiquement'):
            self.assertIn(fragment,intro)
        self.assertNotIn('SelfTest.network(',create)
        self.assertIn('this::start',create)

    def test_audit_operations_guard_shared_workers(self):
        s=source('TestCenterActivity')
        guard=s.split('private boolean operationBlocked()',1)[1].split('private void confirmStartEndurance',1)[0]
        for marker in ('CAMPAIGN.busy()','REPORT_PREPARATION.get()','pendingExport!=null','REPORT_IO.busy()'):
            self.assertIn(marker,guard)
        for method in ('private void start()','private void confirmStartEndurance(int minutes)','private void startEndurance(int minutes)','private void prepareReport(int action)'):
            self.assertIn('if(operationBlocked())return;',s.split(method,1)[1].split('private ',1)[0])
        clear=s.split('private void confirmClearEndurance()',1)[1].split('private void startEndurance',1)[0]
        self.assertEqual(clear.count('if(operationBlocked())return;'),2)
        self.assertIn('if(running||preparingReport)return;if(operationBlocked())return;',s)

    def test_audit_report_deltas_checked(self):
        s=source('TestCenterActivity')
        self.assertIn('if(same)b.append(" delta_total=").append(AuditCampaign.delta(startSnapshot.rows[i][0],x[0]))',s)
        self.assertIn('AuditCampaign.delta(startSnapshot.rows[i][1],x[1])',s)

    def test_portable_import_lifecycle(self):
        s=source('TestCenterActivity')
        choose=s.split('private void chooseImport()',1)[1].split('private void receiveImport',1)[0]
        receive=s.split('private void receiveImport(',1)[1].split('private void chooseExport',1)[0]
        for marker in ('operationBlocked()', 'current==null', 'pendingImport=true', 'Intent.ACTION_OPEN_DOCUMENT', 'Intent.CATEGORY_OPENABLE'):
            self.assertIn(marker,choose)
        for marker in ('pendingImport=false', '!expected||current==null', '"content".equals(source.getScheme())', 'REPORT_PREPARATION.compareAndSet(false,true)', 'new Thread', 'try(InputStream input=', 'finally{REPORT_PREPARATION.set(false);}', '!resumed||token!=reportGeneration||current!=local', 'deliverReport(7,output)'):
            self.assertIn(marker,receive)
        self.assertNotIn('takePersistableUriPermission',receive)
        self.assertLess(receive.index('new Thread'),receive.index('openInputStream'))
        self.assertLess(receive.index('!resumed||token!=reportGeneration||current!=local'),receive.index('deliverReport(7,output)'))

    def test_import_interrupt_keeps_guard_until_worker_finishes(self):
        s=source('TestCenterActivity')
        pause=s.split('protected void onPause()',1)[1].split('protected void onDestroy()',1)[0]
        destroy=s.split('protected void onDestroy()',1)[1]
        self.assertIn('if(importWorker!=null)importWorker.interrupt()',pause)
        self.assertIn('if(importWorker!=null)importWorker.interrupt()',destroy)
        self.assertNotIn('REPORT_PREPARATION.set(false)',pause+destroy)
        self.assertIn('fichier éventuellement incomplet',s)

    def test_plain_language_keeps_safety_context(self):
        strings = {e.attrib['name']: e.text for e in ET.parse(RES / 'values/strings.xml').getroot().findall('string')}
        self.assertEqual(strings['endurance_clear'], 'Effacer le rapport')
        self.assertIn('déjà exportés', strings['ui_clear_report_detail'])
        self.assertIn('non facturée', strings['auto_updates'])
        self.assertIn('compatible', strings['ui_audit_import_invalid'])
        self.assertIn('%3$,d', strings['ui_diagnostic_summary'])
        self.assertIn('ne prouvent pas', strings['ui_audit_confirm_conditions'])
        self.assertIn('Confirmez', strings['ui_audit_confirm_conditions'])
        self.assertIn('R.string.ui_audit_confirm_conditions', source('TestCenterActivity'))
        self.assertEqual(source('TestCenterActivity').count('getString(R.string.ui_audit_interrupted)'), 2)

    def test_motion_is_finite_and_respects_system(self):
        s=source('UiMotion')
        for marker in ('STATUS_MS=240L, PAGE_MS=220L','ValueAnimator.areAnimatorsEnabled()', '!power.isPowerSaveMode()', 'view.isShown()', 'view.isAttachedToWindow()', 'view.animate().cancel()', 'view.setAlpha(1f);view.setTranslationY(0f)', 'setDuration(STATUS_MS)', 'setDuration(PAGE_MS)'):
            self.assertIn(marker,s)
        for marker in ('Handler','postDelayed','setRepeatCount','withEndAction','setListener'):
            self.assertNotIn(marker,s)

    def test_memory_measurement_contract(self):
        for name in ('MainActivity','TestCenterActivity','MemoryProbe','EnduranceProbe'):
            code=source(name)
            self.assertNotIn('Debug.getPss()',code,name)
            self.assertIn('summary.total-pss',code,name)
            self.assertIn('Debug.getMemoryInfo(',code,name)
        center=source('TestCenterActivity')
        self.assertIn('Debug.MemoryInfo memory=memorySnapshot();',center)
        self.assertIn('append(memory.getMemoryStat("summary.total-pss")).append("\\n").append(memoryDetails(memory))',center)
        self.assertIn('private static String memoryDetails(Debug.MemoryInfo m)',center)

    def test_motion_only_on_changed_visible_state_and_cancels(self):
        s=source('MainActivity')
        render=s.split('private void render()',1)[1]
        self.assertIn('boolean repaint=look!=shownLook||',render)
        self.assertIn('if(repaint)applyLook();',render)
        self.assertIn('if(!homeArt)face.stop();',render)
        face=source('FaceView')
        for marker in ('if(next==look)return;','if(!animate||!UiMotion.allowed(this))','setDuration(UiMotion.STATUS_MS)','morph.cancel()','onDetachedFromWindow(){stop();'):
            self.assertIn(marker,face)
        for marker in ('setRepeatCount','Handler','postDelayed','postInvalidateDelayed'):
            self.assertNotIn(marker,face)
        self.assertIn('if(resumed&&changed)',render)
        self.assertIn('boolean homeArt=artworkStarted&&selectedTab==MainTab.HOME;',render)
        self.assertIn('boolean protectionArt=artworkStarted&&selectedTab==MainTab.PROTECTION;',render)
        self.assertLess(render.index('if(protectionArt&&protectionMascot!=null){'),render.index('protectionMascot.setImageResource(mascotId)'))
        self.assertLess(render.index('protectionMascot.setImageResource(mascotId)'),render.index('UiMotion.statusChanged(protectionMascot)'))
        self.assertIn('protectionMascot.setImageDrawable(null);protectionMascot.setTag(null)',render)
        self.assertIn('selectedTab=next;\n        refreshBottomNavigation();\n        if(artworkStarted)render();\n        pages[next.ordinal()].setVisibility(View.VISIBLE);',s)
        self.assertIn('super.onStart();artworkStarted=true;render();',s)
        self.assertIn('if(protectionMascot!=null){protectionMascot.setImageDrawable(null);protectionMascot.setTag(null);}artworkStarted=false;super.onStop();',s)
        select=s.split('private void selectTab(',1)[1].split('void onBackPressed()',1)[0]
        self.assertLess(select.index('UiMotion.reset(pages[selectedTab.ordinal()])'),select.index('setVisibility(View.GONE)'))
        self.assertIn('if(resumed)UiMotion.enterPage(pages[next.ordinal()])',select)
        pause=s.split('protected void onPause()',1)[1].split('protected void onStop()',1)[0]
        self.assertIn('for(ScrollView page:pages)UiMotion.reset(page)',pause)
        self.assertIn('face.stop();for(FaceView eyes:peeks)eyes.stop();UiMotion.reset(protectionMascot)',pause)

    def test_accessible_navigation_layout_and_panes(self):
        s=source('MainActivity')
        self.assertIn('buildBottomNavigation(root);',s)
        self.assertIn('b.setSelected(i==selected)',s)
        self.assertIn('scroll.setAccessibilityPaneTitle(getText(titles[tab.ordinal()]))',s)
        self.assertIn('if(Build.VERSION.SDK_INT>=28)',s)
        self.assertIn('v.setAccessibilityHeading(true)',s)
        for heading in ('status','protectionTitle'):
            self.assertIn('stateHeading('+heading+')',s)
        for count in ('activityCount',):
            self.assertNotIn('stateHeading('+count+')',s)
        for view in ('exceptionStatus','protectionException'):
            self.assertIn(view+'.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)',s)

    def test_brand_text_and_control_contrast(self):
        def lum(color):
            v=[int(color[i:i+2],16)/255 for i in (1,3,5)]
            return sum(w*(x/12.92 if x<=0.04045 else ((x+0.055)/1.055)**2.4) for w,x in zip((.2126,.7152,.0722),v))
        for folder in ('values','values-night'):
            colors={e.get('name').removeprefix('pepouze_'):e.text for e in ET.parse(RES/folder/'pepouze_colors.xml').getroot()}
            for fg,bg,limit in [('onsurface','surface',4.5),('onsurfacevariant','surface',4.5),('onsurfacevariant','background',4.5),('onprimary','primary',4.5),('onprimarycontainer','primarycontainer',4.5),('error','background',4.5),('outline','surface',3)]:
                a,b=sorted((lum(colors[fg]),lum(colors[bg])))
                self.assertGreaterEqual((b+.05)/(a+.05),limit,(folder,fg,bg))

    def test_integration_restores_all_optional_sections(self):
        s=source('MainActivity')
        self.assertIn('BrandUi.Section settings,vpnDetails,advancedSettings;',s)
        self.assertIn('vpnDetails=new BrandUi.Section(protection,',s)
        self.assertIn('vpnDetails.setExpanded(b.getBoolean("vpn_details_open"))',s)
        self.assertIn('out.putBoolean("vpn_details_open",vpnDetails.isExpanded())',s)
        self.assertIn('settings.setExpanded(b.getBoolean("settings_open"))',s)
        self.assertIn('out.putBoolean("settings_open",settings.isExpanded())',s)
        self.assertIn('advancedSettings.setExpanded(b.getBoolean("advanced_open"))',s)
        self.assertIn('out.putBoolean("advanced_open",advancedSettings.isExpanded())',s)

    def test_integration_diagnostic_loading_is_bounded_by_worker(self):
        s=source('MainActivity').split('private void diagnostic()',1)[1].split('private void showDiagnostic(',1)[0]
        self.assertLess(s.index('diagnosticButton.setEnabled(false)'),s.index('setIfChanged(diagnosticButton,R.string.ui_diagnostic_loading)'))
        self.assertLess(s.index('setIfChanged(diagnosticButton,R.string.ui_diagnostic_loading)'),s.index('new Thread('))
        self.assertLess(s.index('if(isFinishing()||isDestroyed())return;'),s.index('diagnosticButton.setEnabled(true)'))
        self.assertLess(s.index('setIfChanged(diagnosticButton,R.string.ui_diagnostic)'),s.index('if(resumed&&request==diagnosticRequest&&selectedTab==MainTab.ACTIVITY)showDiagnostic'))

    def test_integration_update_failure_remains_fail_closed(self):
        s=source('MainActivity').split('private void installUpdate()',1)[1]
        for marker in ('Uri verified=null;boolean failed=false;','try{verified=Updates.verifiedUri(app);}catch(RuntimeException e){failed=true;}','final Uri candidate=verified;final boolean ok=candidate!=null,checkFailed=failed;', 'checkingInstall=false;', 'if(checkFailed){Toast.makeText(this,R.string.ui_update_check_failed,Toast.LENGTH_LONG).show();return;}', 'if(!ok){', 'if(!resumed||isFinishing()||isDestroyed()||request!=installRequest||(selectedTab!=MainTab.HOME&&selectedTab!=MainTab.SETTINGS))return;'):
            self.assertIn(marker,s)
        self.assertLess(s.index('checkingInstall=false;'),s.index('updateInstallControls();',s.index('checkingInstall=false;')))
        self.assertLess(s.index('if(request!=installRequest)return;'),s.index('if(checkFailed)'))
        self.assertLess(s.index('if(checkFailed)'),s.index('if(!ok)'))
        self.assertLess(s.index('if(!ok)'),s.index('Intent.ACTION_VIEW'))
        self.assertIn('setDataAndType(candidate,',s)
        self.assertIn('ApkProvider.uri(r).equals(u)',source('Updates'))
        self.assertIn('if (r == null || !valid(c, apk(c), r)) throw new FileNotFoundException',source('Updates'))

    def test_worker_launch_failure_restores_controls_and_never_acknowledges_exception(self):
        s=source('MainActivity')
        for name, restore, error in (
            ('bp-diagnostic', ('diagnosticButton.setEnabled(true)', 'setIfChanged(diagnosticButton,R.string.ui_diagnostic)'), 'ui_diagnostic_failed'),
            ('bp-app-exceptions', ('appsButton.setEnabled(true)', 'appsButton.setText(R.string.ui_apps)'), 'ui_apps_failed'),
            ('bp-install-check', ('checkingInstall=false', 'updateInstallControls()'), 'ui_update_check_failed'),
            ('bp-exceptions', (), 'ui_exceptions_pending'),
        ):
            marker='},"'+name+'").start();}catch(RuntimeException e){'
            self.assertIn(marker,s)
            failure=s.split(marker,1)[1].split('}',1)[0]
            for token in restore:
                self.assertIn(token,failure)
            self.assertIn('R.string.'+error,failure)
            self.assertNotIn('ui_exceptions_saved',failure)
            self.assertNotIn('startActivity(',failure)
            self.assertNotIn('Rules.load(',failure)

    def test_report_preparation_cancellation_and_campaign_delivery_order(self):
        s=source('TestCenterActivity')
        prepare=s.split('private void prepareReport(int action)',1)[1].split('private void deliverReport',1)[0]
        self.assertIn('preparationWorker=new Thread',prepare)
        self.assertEqual(prepare.count('RuleParser.checkInterrupted();'),2)
        self.assertIn('catch(IOException|RuntimeException ignored){value=null;}finally{REPORT_PREPARATION.set(false);}',prepare)
        self.assertLess(prepare.index('preparationWorker=null;preparingReport=false;'),prepare.index('if(!resumed||token!=reportGeneration)return;'))
        for method in ('protected void onPause()', 'protected void onDestroy()'):
            self.assertIn('if(preparationWorker!=null)preparationWorker.interrupt()',s.split(method,1)[1].split('}',1)[0])
        campaign=s.split('private void start()',1)[1].split('private void finishCampaign',1)[0]
        self.assertLess(campaign.index('finally{CAMPAIGN.release();}'),campaign.index('finishCampaign(output,status,completed);'))
        self.assertIn('dialog.setOnDismissListener(d->{if(previewDialog==dialog)previewDialog=null;})',s)

    def test_domain_search_is_private_and_removal_uses_draft_index(self):
        s=source('MainActivity').split('private void exceptions()',1)[1].split('private void legacyExceptions(',1)[0]
        for marker in ('PrivacyUi.privateInput(search)', 'searchLabel.setLabelFor(search.getId())', 'draft.matchingIndices(search.getText().toString())', 'int draftIndex=visibleIndices.get(position)', 'draft.remove(draftIndex)', 'R.string.ui_domain_search_empty', 'String raw=draft.raw()'):
            self.assertIn(marker,s)
        self.assertNotIn('draft.remove(position)',s)
        self.assertNotIn('adapter.getFilter()',s)

    def test_exception_rotation_is_memory_only(self):
        s=source('MainActivity')
        for marker in ('onRetainNonConfigurationInstance()', 'isChangingConfigurations()', 'getLastNonConfigurationInstance()', 'restore.matches(saved,Rules.currentExceptionEdit())', 'retainedException=null', 'exceptionSnapshot=null', 'restore.input', 'restore.search', 'restore.raw', 'trackExceptionEditor(dialog,', 'new ExceptionInput.EditorTransfer(exceptionSnapshot.get())', '((ExceptionInput.EditorTransfer)retained).take()', 'exceptionConfirmation.dismiss()', 'Rules.isCurrentExceptionEdit(revision)'):
            self.assertIn(marker,s)
        state=source('ExceptionInput').split('static final class EditorState',1)[1].split('static final int MAX_CHARS',1)[0]
        for forbidden in ('Bundle','Context','Activity','View','Serializable','Parcelable'):
            self.assertNotIn(forbidden,state)
        save=s.split('void onSaveInstanceState(Bundle out)',1)[1].split('private void protectionHelp',1)[0]
        self.assertNotIn('retainedException',save)
        self.assertNotIn('exceptionSnapshot',save)

    def test_security_exception_confirmation_and_advanced_scope(self):
        s=source('MainActivity')
        method=s.split('private void openSecurityExceptions()',1)[1].split('private void exceptions()',1)[0]
        for marker in ('selectedTab!=MainTab.PROTECTION','PrivacyUi.privateInput(input)', 'ExceptionInput.validate(raw)', 'ExceptionInput.acceptsEdit(dest.length(),dend-dstart,end-start)', 'setMessage(R.string.ui_security_exceptions_warning)', 'setPositiveButton(R.string.ui_security_exceptions_confirm,(d,w)->submitSecurityExceptions(original,raw))','SECURITY_EXCEPTION_BUSY.compareAndSet(false,true)','Rules.setSecurityExceptions(app,original,raw)','finally{SECURITY_EXCEPTION_BUSY.set(false);}'):
            self.assertIn(marker,method)
        self.assertIn('securityExceptionButton=button(exclusionsCard,',s)
        self.assertIn('&&!securityPending&&!securityWriteFailed&&!securityBusy',s)
        self.assertIn('actualSecurity.index.hasSecurityExceptions()',s)
        self.assertIn('if(both&&securityExceptionsApplied)description=excludedApps?',s)
        self.assertIn('if(securityExceptionDialog!=null)securityExceptionDialog.dismiss()',s.split('void onPause()',1)[1])
        self.assertNotIn('putString(',method)

    def test_v3_welcome_support_and_offline_attribution(self):
        main=source('MainActivity')
        strings={x.get('name'):x.text or '' for x in ET.parse(RES/'values/strings.xml').getroot().findall('string')}
        welcome=main.split('private void showWelcome(boolean first)',1)[1].split('private void supportMail',1)[0]
        self.assertIn('if(first&&getSharedPreferences("bp",0).getBoolean("welcome_v3_seen",false))return;',welcome)
        self.assertIn('if(first){getSharedPreferences("bp",0).edit().putBoolean("welcome_v3_seen",true).apply();',welcome)
        self.assertIn('setPositiveButton(first?R.string.welcome_activate:R.string.welcome_done',welcome)
        self.assertNotIn('VpnService.prepare',welcome)
        self.assertNotIn('deliverChoice',welcome)
        self.assertIn('!DnsVpn.active&&!DnsVpn.recovering){selectTab(MainTab.HOME);toggleVpn();}',welcome)
        self.assertIn('if(welcomeDialog!=null)welcomeDialog.dismiss();',main)
        self.assertIn('()->showWelcome(false)',main)
        self.assertIn('Android vous demandera votre autorisation',strings['welcome_message'])
        self.assertIn('ne remplace pas un antivirus',strings['brand_limits'])
        self.assertIn('ne vous rend pas anonyme',strings['ui_protection_permission_detail'])
        mail=main.split('private void supportMail(boolean bug)',1)[1].split('private void openTests()',1)[0]
        self.assertIn('SUPPORT_EMAIL="pepouz.app@gmail.com"',main)
        self.assertIn('Intent.ACTION_SENDTO',mail)
        self.assertIn('Uri.encode(subject)',mail)
        self.assertIn('Uri.encode(body)',mail)
        self.assertIn('catch(ActivityNotFoundException|SecurityException failure)',mail)
        self.assertIn('setPositiveButton(R.string.support_copy',mail)
        for marker in ('EXTRA_STREAM','Settings.Secure','getSharedPreferences','Net.','diagnostics','getInstalledPackages'):
            self.assertNotIn(marker,mail)
        self.assertIn('Aucun message ni rapport ne sera envoyé automatiquement',strings['support_privacy'])
        notices=main.split('private void showSources()',1)[1].split('private AlertDialog welcomeDialog',1)[0]
        for marker in ('getAssets().open("ADS-ATTRIBUTION.txt")','bytes.size()+n>65536','about_no_adaway_notice','about_notice_unavailable','StandardCharsets.UTF_8'):
            self.assertIn(marker,notices)
        self.assertNotIn('Net.',notices)
        self.assertIn('CC BY 3.0',strings['about_adaway_source'])
        self.assertIn('sans extension aux sous-domaines',strings['about_adaway_source'])
        self.assertIn('ne remplace pas les notices complètes',strings['about_components'])

if __name__ == '__main__': unittest.main(verbosity=2)
