#!/usr/bin/env python3
import copy, importlib.util, pathlib, unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parent
def load(n):
    s=importlib.util.spec_from_file_location(n,ROOT/(n+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
c=load('review-private-092-campaign')
t=load('test-review-private-092-evidence')
def state(old=False):
    return {'version':'0.9.1' if old else '0.9.2','version_code':38 if old else 39,
            'apk_sha256':c.q.OLD if old else c.q.NEW,'api':36,'abi':'arm64-v8a'}
def cont():
    return dict(uid_unchanged=True,first_install_time_unchanged=True,no_reboot_observed=True,data_inode_compared=True,boot_id_compared=True)
def row(phase,i,uptime):
    x=t.row('operator-current',uptime,i);x.update(phase=phase,boot_id_compared=True);return x
def device(upgrade=True):
    x=dict(schema='pepouz-private-092-device-v2',apk_sha256=c.q.NEW,probe_sha256=c.q.m.PROBE_SHA,operational_approval=False,publication_authorized=False,
           mode='upgrade' if upgrade else 'compatibility',after=state(),final=state(),final_continuity=cont())
    if upgrade:x.update(status='REPORTED_IN_PLACE_UPGRADE_PASS',before=state(True),continuity=cont(),operator_declared_no_manual_reactivation=True,
                        operator_declared_data_continuity=True,dns_before=row('before',4,100),dns_after=row('after',5,120))
    else:x.update(status='REPORTED_DEVICE_COMPATIBILITY_PASS',dns_after=row('compatibility',6,100),visual={k:k!='onboarding' for k in c.q.m.VISUAL})
    return x
def sig():
    return dict(apk_sha256=c.r.APK,source_unsigned_sha256=c.r.UNSIGNED,signer_sha256=c.r.m.CERT,binary_checks='passed',payload_unchanged=True,
                version='0.9.2',version_code=39,private_candidate=True,publication_authorized=False,operational_approval=False)
def campaign(devices=()):
    return c.campaign(*t.fixture(),sig(),c.r.SIGNING,devices)
class Tests(unittest.TestCase):
    def test_primary_only(self):
        x=campaign();self.assertEqual(x['reported_upgrade_count'],0);self.assertEqual(x['primary']['dns_checks'],36);self.assertFalse(x['operational_approval'])
    def test_upgrade_compatibility(self):
        a,b=device(),device(False);b['after']['api']=b['final']['api']=26
        x=campaign([(a,'a'*64),(b,'b'*64)])
        self.assertEqual(x['reported_upgrade_count'],1);self.assertEqual(x['reported_compatibility_count'],1)
        self.assertEqual(x['observed_api_abi_classes'],[(26,'arm64-v8a'),(36,'arm64-v8a')]);self.assertFalse(x['publication_authorized'])
        self.assertFalse(x['device_reports'][1]['onboarding_operator_declared'])
    def test_invalid_identity(self):
        for k,v in [('apk_sha256','0'*64),('probe_sha256','0'*64),('schema','pepouz-private-092-device-v1'),('operational_approval',True),('publication_authorized',True),('status','INCOMPLETE_OR_FAIL'),('failure_stage','VISUAL')]:
            d=device();d[k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):c.review_device(d)
    def test_install_continuity(self):
        for k in ('uid_unchanged','first_install_time_unchanged','no_reboot_observed'):
            d=device();d['continuity'][k]=False
            with self.subTest(k=k),self.assertRaises(ValueError):c.review_device(d)
        d=device();d['continuity']['data_inode_compared']=False
        self.assertFalse(c.review_device(d)[0]['continuity']['data_inode_compared'])
    def test_version_class_and_declarations(self):
        for modify in (lambda d:d['before'].update(version_code=39),lambda d:d['after'].update(api=25),lambda d:d['final'].update(abi='x86'),
                       lambda d:d.update(operator_declared_no_manual_reactivation=False),lambda d:d.update(operator_declared_data_continuity=False)):
            d=device();modify(d)
            with self.assertRaises(ValueError):c.review_device(d)
    def test_dns_negatives(self):
        for modify in (lambda d:d['dns_after']['records'].pop(),lambda d:d['dns_after']['before'].update(vpn_owner_observation=False),
                       lambda d:d['dns_after']['records'][0].update(latency_us=-1),lambda d:d['dns_after'].update(nonce='4'*32),
                       lambda d:d['dns_after']['before'].update(uptime_seconds=10),lambda d:d['dns_after'].update(boot_id_compared=1)):
            d=device();modify(d)
            with self.assertRaises(ValueError):c.review_device(d)
    def test_duplicate_input_and_campaign_nonce(self):
        d=device()
        with self.assertRaises(ValueError):campaign([(d,'a'*64),(device(False),'a'*64)])
        d['dns_before']['nonce']='1'*32
        with self.assertRaises(ValueError):campaign([(d,'a'*64)])
    def test_visual_scope(self):
        d=device(False);d['visual']['navigation']=False
        with self.assertRaises(ValueError):c.review_device(d)
    def test_signing_pin(self):
        with self.assertRaises(ValueError):c.campaign(*t.fixture(),sig(),'0'*64,[])
    def test_probe_boot_change_and_no_raw_boot_id(self):
        def fake(boot):
            def smoke(dev,observe,row):row.update(status='PASS',before=t.obs(10,t.A),after=t.obs(11,boot))
            return smoke
        with patch.object(c.q.m,'smoke',side_effect=fake(t.A)):
            row=c.q.probe(None,None,'0',c.q.NEW,'compatibility')
            self.assertTrue(row['boot_id_compared']);self.assertNotIn('boot_id',row['before']);self.assertNotIn('boot_id',row['after'])
        with patch.object(c.q.m,'smoke',side_effect=fake(t.B)),self.assertRaisesRegex(c.q.m.Refused,'DNS_BOOT_CHANGED'):
            c.q.probe(None,None,'0',c.q.NEW,'compatibility')
if __name__=='__main__':unittest.main(verbosity=2)
