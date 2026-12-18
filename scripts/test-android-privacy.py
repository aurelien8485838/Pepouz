#!/usr/bin/env python3
"""Source-policy regression tests (not Android instrumentation)."""
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'app/src/main'
A = '{http://schemas.android.com/apk/res/android}'
JAVA = MAIN / 'java/fr/bloquepub/app'
PERMISSIONS = {'INTERNET', 'ACCESS_NETWORK_STATE', 'FOREGROUND_SERVICE',
               'FOREGROUND_SERVICE_SPECIAL_USE', 'POST_NOTIFICATIONS',
               'RECEIVE_BOOT_COMPLETED', 'REQUEST_INSTALL_PACKAGES'}
DOMAINS = {'root', 'file', 'database', 'sharedpref', 'external', 'device_root',
           'device_file', 'device_database', 'device_sharedpref'}


def check_manifest(manifest, allow_boot=False, center_in_main=True):
    # Defaults deliberately preserve the historical negative-control contract.
    # Current release callers supply the explicitly qualified component profile.
    assert {p.get(A+'name') for p in manifest.findall('uses-permission')} == {'android.permission.'+p for p in PERMISSIONS}
    assert all(p.tag == 'uses-permission' for p in manifest if p.tag.startswith('uses-permission'))
    assert len(manifest.findall('uses-permission')) == len(PERMISSIONS)
    assert all(set(p.attrib) == {A+'name'} and not list(p) for p in manifest.findall('uses-permission'))
    assert A+'sharedUserId' not in manifest.attrib and A+'sharedUserLabel' not in manifest.attrib
    app = manifest.find('application')
    for key, value in {'allowBackup':'false','fullBackupContent':'false',
                       'dataExtractionRules':'@xml/data_extraction_rules',
                       'usesCleartextTraffic':'false'}.items():
        assert app.get(A+key) == value, key
    expected = {'.MainActivity': ('activity','true',None),
                '.DnsVpn': ('service','true','android.permission.BIND_VPN_SERVICE'),
                '.RefreshJob': ('service','true','android.permission.BIND_JOB_SERVICE'),
                '.ApkProvider': ('provider','false',None)}
    if center_in_main:
        expected['.TestCenterActivity'] = ('activity','false',None)
    if allow_boot:
        expected['.BootReceiver'] = ('receiver','false',None)
    actual = {c.get(A+'name'):(c.tag,c.get(A+'exported'),c.get(A+'permission'))
              for c in app if c.tag in {'activity','activity-alias','service','receiver','provider'}}
    assert actual == expected
    assert sum(c.tag in {'activity','activity-alias','service','receiver','provider'} for c in app) == len(expected)
    if allow_boot:
        boot = app.find('receiver')
        assert boot.attrib == {A+'name':'.BootReceiver', A+'exported':'false'}
        assert len(boot)==1 and boot[0].tag=='intent-filter' and not boot[0].attrib
        assert len(boot[0])==1 and boot[0][0].tag=='action'
        assert boot[0][0].attrib == {A+'name':'android.intent.action.BOOT_COMPLETED'} and not list(boot[0][0])
    assert app.get(A+'networkSecurityConfig') is None
    assert app.get(A+'debuggable') in (None, 'false')
    p = app.find('provider')
    assert p.get(A+'authorities') == '${applicationId}.apk'
    assert p.get(A+'grantUriPermissions') == 'false'
    assert set(p.attrib) == {A+k for k in ('name','authorities','exported','grantUriPermissions')}
    assert [(g.tag,g.attrib) for g in p] == [('grant-uri-permission',{A+'pathPrefix':'/update/'})]
    assert not list(p[0])


def check_package_visibility(manifest):
    # The inventory is limited to visible launcher activities, never all installed apps.
    queries=manifest.findall('queries')
    assert len(queries)==1 and not queries[0].attrib
    assert len(queries[0])==1 and queries[0][0].tag=='intent' and not queries[0][0].attrib
    nodes=queries[0][0]
    assert len(nodes)==2 and all(not list(node) for node in nodes)
    assert [(node.tag,node.attrib) for node in nodes]==[
        ('action',{A+'name':'android.intent.action.MAIN'}),
        ('category',{A+'name':'android.intent.category.LAUNCHER'})]


def check_backup(rules):
    assert rules.tag == 'data-extraction-rules' and not rules.attrib
    assert sorted(node.tag for node in rules) == ['cloud-backup','device-transfer']
    for node in rules:
        assert not node.attrib
        assert len(node) == len(DOMAINS)
        assert all(e.tag == 'exclude' and set(e.attrib) == {'domain','path'} and e.get('path') == '.' and not list(e) for e in node)
        assert {e.get('domain') for e in node} == DOMAINS


class PrivacyPolicy(unittest.TestCase):
    # Current shared release manifest: private boot receiver and debug-only test center.
    allow_boot = True
    center_in_main = False
    def assert_manifest(self, manifest):
        check_manifest(manifest, self.allow_boot, self.center_in_main)
    def manifest(self):
        return ET.parse(MAIN/'AndroidManifest.xml').getroot()
    def rules(self):
        return ET.parse(MAIN/'res/xml/data_extraction_rules.xml').getroot()
    def test_manifest(self):
        self.assert_manifest(self.manifest())
    def test_package_visibility_is_limited_to_launchers(self):
        check_package_visibility(self.manifest())
        for variant in ('package','provider','query','category'):
            with self.subTest(variant=variant):
                m=self.manifest();q=m.find('queries')
                if variant=='query': ET.SubElement(m,'queries')
                elif variant=='category': q.find('intent/category').set(A+'name','android.intent.category.DEFAULT')
                else: ET.SubElement(q,variant,{A+'name':'fr.example.other'})
                with self.assertRaises(AssertionError):check_package_visibility(m)

    def test_backup(self):
        check_backup(self.rules())
    def test_permission_addition_rejected(self):
        m = self.manifest(); ET.SubElement(m,'uses-permission',{A+'name':'android.permission.READ_CONTACTS'})
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_exported_test_center_rejected(self):
        m = self.manifest()
        center = m.find("application/activity[@"+A+"name='.TestCenterActivity']")
        if self.center_in_main:
            center.set(A+'exported','true')
        else:
            assert center is None
            ET.SubElement(m.find('application'), 'activity', {A+'name':'.TestCenterActivity', A+'exported':'true'})
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_release_recipe_components_rejected(self):
        for name in ('.TestCenterActivity','.DohRecipeActivity','.VpnRecipeActivity'):
            for exported in ('false','true'):
                with self.subTest(name=name,exported=exported):
                    m=self.manifest()
                    ET.SubElement(m.find('application'),'activity',{A+'name':name,A+'exported':exported})
                    with self.assertRaises(AssertionError): self.assert_manifest(m)

    def test_vpn_permission_removed_rejected(self):
        m = self.manifest(); del m.find('application/service').attrib[A+'permission']
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_broad_uri_grant_rejected(self):
        m = self.manifest(); m.find('application/provider').set(A+'grantUriPermissions','true')
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_prefix_grant_rejected(self):
        m = self.manifest(); p=m.find('application/provider/grant-uri-permission'); p.attrib={A+'pathPrefix':'/'}
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_missing_transfer_exclusion_rejected(self):
        r=self.rules(); node=r.find('device-transfer'); node.remove(node.find("exclude[@domain='sharedpref']"))
        with self.assertRaises(AssertionError): check_backup(r)
    def test_cleartext_rejected(self):
        m=self.manifest();m.find('application').set(A+'usesCleartextTraffic','true')
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_permission_attributes_rejected(self):
        for attribute, value in (('maxSdkVersion','32'), ('usesPermissionFlags','neverForLocation')):
            with self.subTest(attribute=attribute):
                m=self.manifest(); m.find('uses-permission').set(A+attribute,value)
                with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_shared_uid_rejected(self):
        m=self.manifest(); m.set(A+'sharedUserId','fr.example.shared')
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_debuggable_placeholder_rejected(self):
        m=self.manifest(); m.find('application').set(A+'debuggable','${debuggable}')
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_provider_extra_path_permission_rejected(self):
        m=self.manifest(); ET.SubElement(m.find('application/provider'),'path-permission',{A+'pathPrefix':'/', A+'readPermission':'android.permission.INTERNET'})
        with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_provider_extra_attributes_rejected(self):
        for key,value in (('multiprocess','true'),('readPermission','android.permission.INTERNET')):
            with self.subTest(key=key):
                m=self.manifest(); m.find('application/provider').set(A+key,value)
                with self.assertRaises(AssertionError): self.assert_manifest(m)
    def test_duplicate_backup_section_rejected(self):
        r=self.rules(); node=ET.SubElement(r,'cloud-backup'); ET.SubElement(node,'include',{'domain':'file','path':'.'})
        with self.assertRaises(AssertionError): check_backup(r)
    def test_duplicate_backup_exclusion_rejected(self):
        r=self.rules(); ET.SubElement(r.find('device-transfer'),'exclude',{'domain':'file','path':'.'})
        with self.assertRaises(AssertionError): check_backup(r)
    def test_unexpected_backup_domain_rejected(self):
        r=self.rules(); ET.SubElement(r.find('cloud-backup'),'exclude',{'domain':'unknown','path':'other'})
        with self.assertRaises(AssertionError): check_backup(r)

    def test_report_state_source_contract(self):
        s=(JAVA/'TestCenterActivity.java').read_text()
        # The simplified screen has no user-entered notes; export formats are in a dialog.
        # Report contents remain in process memory, never Android saved state.
        self.assertNotIn('putString(',s)
        self.assertNotIn('putByteArray(',s)
        self.assertNotIn('new EditText(',s)
        self.assertNotIn('new CheckBox(',s)
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertEqual(create.count('=primary(l,'),1)
        self.assertEqual(create.count('=button(l,'),1)
        self.assertIn('this::chooseSimpleExport',create)
        chooser=s.split('private void chooseSimpleExport()',1)[1].split('private void chooseExport()',1)[0]
        self.assertIn('new int[]{1,0,2,5}',chooser)
        self.assertIn('openInputStream(destination)',s)
        self.assertIn('setPositiveButton(action==0?',s)
        self.assertIn('completedReport!=null;save.setEnabled(enabled)',s)
        for marker in ('result.setSaveEnabled(false)', 'getLastNonConfigurationInstance()',
                       'setRecentsScreenshotEnabled(false)', 'openOutputStream(destination,"wt")',
                       'boolean consent=true;', 'R.string.ui_tests_intro'):
            self.assertIn(marker,s)
        intro=ET.parse(MAIN/'res/values/strings.xml').getroot().find("string[@name='ui_tests_intro']").text
        for fragment in ('example.com','En lançant les tests, vous autorisez','hors du tunnel VPN','Aucun rapport n’est envoyé automatiquement'):
            self.assertIn(fragment,intro)

    def test_privacy_helpers_source_contract(self):
        s=(JAVA/'PrivacyUi.java').read_text()
        for marker in ('setSaveEnabled(false)', 'IMPORTANT_FOR_AUTOFILL_NO',
                       'IME_FLAG_NO_PERSONALIZED_LEARNING', 'android.content.extra.IS_SENSITIVE'):
            self.assertIn(marker,s)
        self.assertLess(s.index('clip.getDescription().setExtras(flags)'),s.index('clipboard.setPrimaryClip(clip)'))
        main=(JAVA/'MainActivity.java').read_text()
        self.assertIn('PrivacyUi.privateInput(e)',main)
        self.assertIn('PrivacyUi.copySensitive(this',main)
    def test_visible_permissions_scope(self):
        main=(JAVA/'SecurityDiagnosticActivity.java').read_text()
        code=main.split('private void visiblePermissions()',1)[1].split('protected final void deviceSecurity()',1)[0]
        for marker in ('Intent.CATEGORY_LAUNCHER', 'queryIntentActivities(launcher,0)',
                       'PackageManager.GET_PERMISSIONS', 'REQUESTED_PERMISSION_GRANTED',
                       'rows.size()>=500', 'request!=permissionsRequest', 'isDestroyed()',
                       'entries[0]=message', 'ACTION_APPLICATION_DETAILS_SETTINGS'):
            self.assertIn(marker,code)
        for forbidden in ('getInstalledApplications', 'getInstalledPackages', 'getSharedPreferences',
                          'Log.', 'openConnection', 'FileOutputStream'):
            self.assertNotIn(forbidden,code)
        self.assertIn('invalidateSecurityDelivery();',main.split('void onPause()',1)[1].split('}',1)[0])
        self.assertIn('permissionsRequest++;',main.split('void invalidateSecurityDelivery()',1)[1].split('}',1)[0])

    def test_permission_report_explicit_aggregate_export(self):
        main=(JAVA/'SecurityDiagnosticActivity.java').read_text()
        inventory=main.split('private void visiblePermissions()',1)[1].split('private void exportSecurityReport(',1)[0]
        chooser=main.split('private void exportSecurityReport(',1)[1].split('private void receiveSecurityExport(',1)[0]
        receiver=main.split('private void receiveSecurityExport(',1)[1].split('protected final void deviceSecurity()',1)[0]
        self.assertIn('final String aggregate=summary.report(partial);',inventory)
        self.assertIn('setMessage(aggregate)',inventory)
        self.assertIn('exportSecurityReport(aggregate,"pépouz-permissions.txt")',inventory)
        self.assertEqual(main.count('exportSecurityReport('),4)
        self.assertIn('exportSecurityReport(delivered,"pépouz-autotests-cyber.txt")',main)
        self.assertIn('Le service de fichiers choisi peut conserver ou synchroniser ce rapport.',chooser)
        self.assertIn('aucun identifiant d’application ni d’administrateur',chooser)
        self.assertLess(chooser.index('setPositiveButton("Choisir la destination"'),chooser.index('Intent.ACTION_CREATE_DOCUMENT'))
        self.assertIn('setType("text/plain")',chooser)
        self.assertIn('String report=pendingSecurityReport;pendingSecurityReport=null;',receiver)
        self.assertLess(receiver.index('if(code!=RESULT_OK)return;'),receiver.index('SECURITY_REPORT_IO.export('))
        self.assertLess(receiver.index('!"content".equals(destination.getScheme())'),receiver.index('SECURITY_REPORT_IO.export('))
        self.assertIn('()->app.getContentResolver().openOutputStream(destination,"wt")',receiver)
        for forbidden in ('packages[','rows.','getSharedPreferences','takePersistableUriPermission','Log.', 'FileOutputStream'):
            self.assertNotIn(forbidden,chooser+receiver)
        self.assertNotIn('onSaveInstanceState(',main)
        for host in ('MainActivity','TestCenterActivity'):
            self.assertNotIn('pendingSecurityReport',(JAVA/(host+'.java')).read_text())

    def test_device_security_observations_only(self):
        main=(JAVA/'SecurityDiagnosticActivity.java').read_text()
        code=main.split('protected final void deviceSecurity()',1)[1].split('@Override protected void onResume()',1)[0]
        for marker in ('getStorageEncryptionStatus()', 'getActiveAdmins()',
                       'return active!=null&&!active.isEmpty();', 'DeviceSecurityCheck.observe(',
                       'DeviceSecurityCheck.report(', 'setMessage(report)', 'exportSecurityReport(report,"pépouz-securite-android.txt")'):
            self.assertIn(marker,code)
        for forbidden in ('getPackageName()', 'flattenToString(', 'getSharedPreferences',
                          'Log.', 'openConnection', 'removeActiveAdmin(', 'setStorageEncryption('):
            self.assertNotIn(forbidden,code)

    def test_provider_read_only_source_contract(self):
        s=(JAVA/'ApkProvider.java').read_text()
        self.assertIn('if(!"r".equals(mode))',s)
        self.assertIn('Updates.openVerified(getContext(),u)',s)
        self.assertIn('ParcelFileDescriptor.MODE_READ_ONLY',(JAVA/'Updates.java').read_text())
        self.assertEqual(s.count('throw new UnsupportedOperationException()'),3)

    def test_update_metadata_and_cache_contract(self):
        s=(JAVA/'Updates.java').read_text()
        for marker in ('if (asset != null) throw new IOException', 'string(asset, "digest")',
                       'string(asset, "browser_download_url")', 'integer(asset, "size")',
                       'boolean pendingValid = valid(c, apk(c), pending);',
                       'UpdatePolicy.checkPending(pendingValid ? pending : null, r);',
                       'if (pendingValid && r.same(pending))', 'Net.copy(in, out, r.size)'):
            self.assertIn(marker,s)
        self.assertNotIn('BloquePub.apk.sha256',s)

    def test_canonical_update_repository(self):
        updates=(JAVA/'Updates.java').read_text()
        policy=(JAVA/'UpdatePolicy.java').read_text()
        self.assertIn('static final String API = "https://api.github.com/repos/aurelien8485838/Pepouze/releases/latest";', updates)
        self.assertIn('static final String BASE = "https://github.com/aurelien8485838/Pepouze/releases/download/";', policy)
        self.assertNotIn('aurelien8485838/BloquePub', updates+policy)
        self.assertIn('static final String NAME = "BloquePub.apk";', policy)
        self.assertIn('Net.get(API, false, metadataBudget)', updates)
        self.assertIn('Net.get(r.url(), true, downloadBudget)', updates)

    def test_update_promotion_contract(self):
        s=(JAVA/'Updates.java').read_text()
        self.assertLess(s.index('!UpdatePolicy.matches(f, r)'),s.index('pm.getPackageArchiveInfo'))
        self.assertLess(s.index('if (!valid(c, tmp, r))'),s.index('tmp.renameTo(apk(c))'))
        self.assertLess(s.index('tmp.renameTo(apk(c))'),s.index('proof.renameTo(receipt(c))'))
        self.assertIn('finally { tmp.delete(); proof.delete(); }',s)
    def test_update_rechecked_at_handoff(self):
        s=(JAVA/'Updates.java').read_text()
        handoff=s.split('ParcelFileDescriptor openVerified',1)[1].split('private static void remove',1)[0]
        self.assertIn('UpdatePolicy.Release r = offered(c, u);',handoff)
        self.assertIn('r == null || !valid(c, apk(c), r)',handoff)
        self.assertIn('r.matchesInstallPath(u.getEncodedPath()) && ApkProvider.uri(r).equals(u)',s)
        self.assertIn('return ParcelFileDescriptor.open',handoff)
        self.assertIn('Updates.verifiedUri(app)',(JAVA/'MainActivity.java').read_text())
        self.assertIn('setDataAndType(candidate,',(JAVA/'MainActivity.java').read_text())
    def test_update_channel_and_notification_guard(self):
        s=(JAVA/'Updates.java').read_text()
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

    def test_export_is_worker_only_and_content_uri(self):
        s=(JAVA/'TestCenterActivity.java').read_text().split('void onActivityResult(',1)[1].split('void onResume()',1)[0]
        self.assertIn('Context app=getApplicationContext()',s)
        self.assertLess(s.index('"content".equals(destination.getScheme())'),s.index('REPORT_IO.exportBytes('))
        self.assertIn('()->app.getContentResolver().openOutputStream(destination,"wt")',s)
        self.assertNotIn('takePersistableUriPermission',s)
        self.assertNotIn('try(OutputStream',s)
    def test_report_deletion_checked(self):
        s=(JAVA/'EnduranceProbe.java').read_text().split('void clear()',1)[1].split('boolean isBusy()',1)[0]
        self.assertIn('checkpoint.delete();ReportIo.requireAbsent(checkpoint.getBaseFile())',s)
        self.assertIn('if(error.isEmpty()){log=null;previous="";}',s)
    def test_recovery_budget_wiring(self):
        s=(JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(retry){recoverTunnel(reason);return recovering?START_STICKY:START_NOT_STICKY;}',s)
        self.assertIn('if(recovering||tun!=null)return START_STICKY;',s)
        self.assertIn('if(!stopping&&recovering&&tun==null){if(AutoStart.canResume(this)&&AutoStart.remaining(this)==0)startTunnel(true);else applyChoice();}',s)
        self.assertIn('recovery.nextDelay(stopping||VpnService.prepare(this)!=null)',s)
    def test_recovery_notification_not_stale(self):
        s=(JAVA/'DnsVpn.java').read_text().split('void tunnelFailed(',1)[1].split('private volatile boolean stopping',1)[0]
        self.assertIn('recovering=true;updateTunnelNotification(R.string.protection_reconnecting);MAIN.postDelayed(recover',s)

    def test_vpn_stale_lifecycle_callbacks(self):
        s=(JAVA/'DnsVpn.java').read_text()
        self.assertIn('if(callback!=this||stopping)return;Resolver r=resolver',s)
        revoke=s.split('void onRevoke()',1)[1].split('private void closeTunnel()',1)[0]
        self.assertIn('MAIN.post(()->{if(destroyed)return;',revoke)
        self.assertIn('void onDestroy(){synchronized(this){destroyed=true;stopping=true;}',s)
        self.assertIn('synchronized(this){if(destroyed)return;stopping=true;AutoStart.remember(this,false);}',revoke)
        loop=s.split('private void loop(',1)[1].split('private byte[] resolveDns(',1)[0]
        self.assertNotIn('getSharedPreferences',loop)
        self.assertIn('MAIN.post(()->tunnelFailed(token,',loop)

    def test_security_rules_production_guard_and_shared_generation(self):
        rules = (JAVA/'Rules.java').read_text()
        vpn = (JAVA/'DnsVpn.java').read_text()
        audit = (JAVA/'TestCenterActivity.java').read_text()
        bootstrap = (JAVA/'ExperimentalFeedBootstrap.java').read_text()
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
        self.assertIn('policy::current', (JAVA/'SelfTest.java').read_text())
        self.assertIn('https://experimental.invalid/feed', bootstrap)
        self.assertIn('if(!ENDPOINT.equals(url))', bootstrap)
        self.assertIn('if(store.floor()==0)', bootstrap)
        for forbidden in ('Net.get(', 'openConnection(', 'PrivateKey', 'Log.'):
            self.assertNotIn(forbidden, bootstrap)

    def test_dns_outage_does_not_close_tun(self):
        s=(JAVA/'DnsVpn.java').read_text()
        watchdog=s.split('private final Runnable watchdog=',1)[1].split('// All tunnel transitions',1)[0]
        self.assertIn('r.prolongedOutage()',watchdog)
        self.assertIn('refreshTunnelNotification()',watchdog)
        self.assertNotIn('tunnelFailed(',watchdog)
        self.assertNotIn('closeTunnel(',watchdog)
        self.assertIn('case DNS_OUTAGE: message=R.string.dns_outage',s)
        self.assertIn('case DNS_OUTAGE_UDP_ONLY: message=R.string.dns_outage_udp_only',s)
        self.assertIn('active=false;dnsOutage=false;resolver=null',s)

if __name__ == '__main__': unittest.main(verbosity=2)
