#!/usr/bin/env python3
import copy,importlib.util,pathlib,types,unittest
from unittest.mock import patch
s=importlib.util.spec_from_file_location('q',pathlib.Path(__file__).with_name('qualify-private-092-device.py'))
q=importlib.util.module_from_spec(s);s.loader.exec_module(q)
DUMP="""Packages:
  Package [fr.bloquepub.app] (abcd):
    versionCode=38 minSdk=26 targetSdk=35
    versionName=0.9.1
    User 0: ceDataInode=1812 installed=true hidden=false stopped=false
      firstInstallTime=2026-12-19 10:11:12
      lastDisabledCaller: null
"""
OLD_DUMP="""Packages:
  Package [fr.bloquepub.app] (abcd):
    versionName=0.9.1
    versionCode=38 minSdk=26 targetSdk=35
    firstInstallTime=2026-12-19 10:11:12
    User 0: installed=true hidden=false stopped=false
"""
A='11111111-1111-1111-1111-111111111111'
def state(version='0.9.1',uptime=100):
    return {'version':version,'code':38 if version=='0.9.1' else 39,'first_install':'2026-12-19 10:11:12','inode':1812,'uid':'10399','device':{'api':36,'abi':'arm64-v8a'},'boot':A,'uptime':uptime}
def samples(*a):
    label=a[-1]
    return {'phase':label,'status':'PASS','nonce':('1' if label=='before' else '2')*32}
class Tests(unittest.TestCase):
    def test_modern_package_fields(self):
        x=q.installation_fields(DUMP,'0')
        self.assertEqual(x,{'version':'0.9.1','code':38,'first_install':'2026-12-19 10:11:12','inode':1812})
    def test_old_api_global_time(self):
        self.assertIsNone(q.installation_fields(OLD_DUMP,'0')['inode'])
    def test_multiuser_refuse_global_time(self):
        with self.assertRaisesRegex(q.m.Refused,'CURRENT_USER_INSTALL_TIME_UNAVAILABLE'):
            q.installation_fields(OLD_DUMP+'    User 10: installed=true\n','0')
    def test_current_user_specific_time(self):
        x=q.installation_fields(DUMP+'    User 10: ceDataInode=25 installed=true\n      firstInstallTime=2026-12-20 11:00:00\n','10')
        self.assertEqual(x['inode'],25);self.assertEqual(x['first_install'],'2026-12-20 11:00:00')
    def test_invalid_packages(self):
        for d in (DUMP.replace('installed=true','installed=false'),DUMP.replace('firstInstallTime=','lastUpdateTime='),DUMP+'    versionName=0.9.2\n',DUMP.replace('ceDataInode=1812','ceDataInode=1812 ceDataInode=22')):
            with self.subTest(d=d),self.assertRaises(q.m.Refused):q.installation_fields(d,'0')
    def test_continuity(self):
        a,b=state(),state('0.9.2',110)
        x=q.continuity(a,b);self.assertTrue(x['data_inode_compared']);self.assertTrue(x['boot_id_compared'])
        b['inode']=None;self.assertFalse(q.continuity(a,b)['data_inode_compared'])
    def test_reject_reinstall_and_change(self):
        a=state()
        for k,v in [('first_install','2026-12-20 11:11:12'),('uid','10400'),('inode',1813),('boot','other'),('uptime',4),('device',{'api':35,'abi':'arm64-v8a'})]:
            b=state('0.9.2',110);b[k]=v
            with self.subTest(k=k),self.assertRaises(q.m.Refused):q.continuity(a,b)
    def test_privacy(self):
        s=q.safe_state(state(),q.OLD)
        self.assertEqual(set(s),{'version','version_code','apk_sha256','api','abi'})
        self.assertNotIn('serial',s)
    def test_refused_consent_no_device(self):
        r=q.run(None,None,'upgrade',lambda _: 'NON')
        self.assertEqual(r['failure_stage'],'CONSENT');self.assertFalse(r['operational_approval'])
    def test_upgrade_positive_sequence(self):
        sequence=[state(),state(uptime=101),state('0.9.2',105),state('0.9.2',106)]
        with patch.object(q.m,'bind_device',return_value='0'),patch.object(q,'installed',side_effect=sequence) as check,patch.object(q,'probe',side_effect=samples) as smoke:
            r=q.run(None,None,'upgrade',lambda _:'OUI')
        self.assertEqual(r['status'],'REPORTED_IN_PLACE_UPGRADE_PASS');self.assertEqual(smoke.call_count,2);self.assertEqual(check.call_count,4)
        self.assertFalse(r['publication_authorized']);self.assertFalse(r['operational_approval'])
        self.assertNotIn('first_install',r['after']);self.assertNotIn('uid',r['after'])
    def test_upgrade_failure_preserved(self):
        a,b=state(),state(uptime=101);c=state('0.9.2',105);c['inode']=99
        with patch.object(q.m,'bind_device',return_value='0'),patch.object(q,'installed',side_effect=[a,b,c]),patch.object(q,'probe',side_effect=samples) as smoke:
            r=q.run(None,None,'upgrade',lambda _:'OUI')
        self.assertEqual(r['failure_stage'],'AFTER_UPGRADE');self.assertEqual(r['error'],'PACKAGE_DATA_INODE_CHANGED');self.assertEqual(smoke.call_count,1)
    def test_compatibility_positive(self):
        with patch.object(q.m,'bind_device',return_value='0'),patch.object(q,'installed',side_effect=[state('0.9.2'),state('0.9.2',110)]),patch.object(q,'probe',side_effect=samples):
            r=q.run(None,None,'compatibility',lambda p:'NON' if 'Premiere ouverture' in p else 'OUI')
        self.assertEqual(r['status'],'REPORTED_DEVICE_COMPATIBILITY_PASS');self.assertFalse(r['visual']['onboarding'])
    def test_compatibility_visual_fail(self):
        with patch.object(q.m,'bind_device',return_value='0'),patch.object(q,'installed',return_value=state('0.9.2')),patch.object(q,'probe',side_effect=samples):
            r=q.run(None,None,'compatibility',lambda p:'NON' if 'Navigation' in p else 'OUI')
        self.assertEqual(r['status'],'INCOMPLETE_OR_FAIL');self.assertEqual(r['failure_stage'],'VISUAL')
    def test_physical_metadata_and_pinned_installed_state(self):
        calls=[]
        data={('shell','am','get-current-user'):'0',('shell','dumpsys','package',q.m.PKG):DUMP,
              ('shell','pm','list','packages','-U','--user','0',q.m.PKG):'package:'+q.m.PKG+' uid:10399',
              ('shell','getprop','ro.build.version.sdk'):'36',('shell','getprop','ro.product.cpu.abi'):'arm64-v8a'}
        def adb(*args):calls.append(args);return data[args]
        dev=types.SimpleNamespace(adb=adb,require_physical=lambda:None,installed_apk_hash=lambda _:q.OLD)
        with patch.object(q.m,'snapshot',return_value={'uptime_seconds':10}),patch.object(q.m,'boot_id',return_value=A):
            out=q.installed(dev,None,'0',q.OLD,'0.9.1',38)
        self.assertEqual(out['uid'],'10399');self.assertTrue(all(x[0]=='shell' for x in calls))
    def test_unsupported_abi(self):
        dev=types.SimpleNamespace(adb=lambda *a:'36' if a[-1]=='ro.build.version.sdk' else 'mips')
        with self.assertRaisesRegex(q.m.Refused,'UNSUPPORTED_ABI'):q.device_class(dev)
    def test_declined_probe_no_install(self):
        with patch.object(q.m,'bind_device',return_value='0'),patch.object(q,'installed',return_value=state()),patch.object(q,'probe') as smoke:
            r=q.run(None,None,'upgrade',lambda p:'NON' if 'avant mise' in p else 'OUI')
        self.assertEqual(r['failure_stage'],'DNS_BEFORE');smoke.assert_not_called()
if __name__=='__main__':unittest.main(verbosity=2)
