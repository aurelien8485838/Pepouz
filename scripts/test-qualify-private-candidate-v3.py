import copy
import importlib.util
import pathlib
import unittest
from unittest.mock import patch

P=pathlib.Path(__file__).resolve().with_name('qualify-private-candidate.py')
spec=importlib.util.spec_from_file_location('recipe_v3',P)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

A='11111111-1111-1111-1111-111111111111'
B='22222222-2222-2222-2222-222222222222'
C='33333333-3333-3333-3333-333333333333'
def obs(t,boot=B,active=True,always=False):
    return {'uptime_seconds':t,'boot_id':boot,'vpn_owner_observation':active,'always_on_matches_candidate':always}
def valid():
    return {'reboot':{'before':obs(1000,A),'after':obs(100),'status':'OBSERVED','operator_declared_no_manual_app_launch':True},
            'dns':[{'network':'postboot','nonce':'a'*32,'status':'PASS','before':obs(101),'after':obs(105),
                    'records':[dict(server=s,transport=t,name=n,latency_us=1000) for s,t,n in sorted(m.EXPECTED)]}],
            'final':obs(106),'operational_approval':False,'publication_authorized':False}
class Dev:
    def adb(self,*args):
        return '1' if args[-1]=='sys.boot_completed' else B
class Clock:
    def __init__(self):self.t=0
    def now(self):return self.t
    def sleep(self,s):self.t+=s

class Tests(unittest.TestCase):
    def test_autonomous_without_always_on(self):
        self.assertEqual(m.postboot_status(valid()),'REPORTED_POSTBOOT_DNS_PASS')
    def test_always_on_not_sufficient(self):
        r=valid();r['reboot']['after']['vpn_owner_observation']=False;r['reboot']['after']['always_on_matches_candidate']=True
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_no_reboot(self):
        r=valid();r['reboot']['after']['boot_id']=A
        self.assertFalse(m.good_reboot(r['reboot']))
    def test_fallback_uptime(self):
        r=valid();r['reboot']['before']['boot_id']=None;r['reboot']['after']['boot_id']=None
        self.assertTrue(m.good_reboot(r['reboot']))
    def test_manual_launch(self):
        r=valid();r['reboot']['operator_declared_no_manual_app_launch']=False
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_dns_missing(self):
        r=valid();r['dns'][0]['records'].pop()
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_dns_duplicate(self):
        r=valid();r['dns'][0]['records'][-1]=r['dns'][0]['records'][0]
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_dns_invalid_latency(self):
        r=valid();r['dns'][0]['records'][0]['latency_us']=-1
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_boot_changes_during_probe(self):
        r=valid();r['dns'][0]['after']['boot_id']=C
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_live_vpn_missing_final(self):
        r=valid();r['final']['vpn_owner_observation']=False
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_early_prompt_order(self):
        events=[]
        def observe():events.append('observe');return obs(1000,A)
        def yes(prompt):events.append(prompt);return True
        report={}
        self.assertTrue(m.reboot_check(Dev(),observe,report,yes,wait=lambda *a:(obs(100),2)))
        self.assertEqual(events[0],'observe')
        self.assertIn('AVANT',events[1])
    def test_retry_after_disconnect(self):
        clock=Clock();events=iter([RuntimeError('ADB'),m.Refused('VPN_OWNER_NOT_VERIFIED'),obs(90)])
        def observe():
            x=next(events)
            if isinstance(x,Exception):raise x
            return x
        out,attempts=m.wait_postboot(Dev(),observe,obs(1000,A),clock.now,clock.sleep,30)
        self.assertEqual(attempts,3);self.assertEqual(out['boot_id'],B)
    def test_timeout(self):
        clock=Clock()
        with self.assertRaisesRegex(m.Refused,'POSTBOOT_TIMEOUT:REBOOT_NOT_OBSERVED'):
            m.wait_postboot(Dev(),lambda:obs(100,A),obs(1000,A),clock.now,clock.sleep,10)
    def test_fatal_identity(self):
        clock=Clock()
        def observe():raise ValueError('EXACT_APK_MISMATCH')
        with self.assertRaisesRegex(ValueError,'EXACT_APK_MISMATCH'):
            m.wait_postboot(Dev(),observe,obs(1000,A),clock.now,clock.sleep,10)
    def test_partial_never_full(self):
        self.assertEqual(m.report_status(valid()),'INCOMPLETE_OR_FAIL')
    def test_declined_dns(self):
        r=valid();r['dns']=[]
        self.assertEqual(m.postboot_status(r),'INCOMPLETE_OR_FAIL')
    def test_no_automatic_admission(self):
        r=valid();m.postboot_status(r)
        self.assertIs(r['operational_approval'],False);self.assertIs(r['publication_authorized'],False)
    def test_boot_id_change_allows_longer_uptime(self):
        self.assertTrue(m.boot_changed(obs(10,A),obs(30,B)))
    def test_missing_boot_id_with_no_decrease_refused(self):
        self.assertFalse(m.boot_changed(obs(10,None),obs(30,None)))
    def test_error_message(self):
        self.assertEqual(m.safe_error(RuntimeError('ADB command failed; check USB debugging and authorization')),'ADB command failed; check USB debugging and authorization')
if __name__=='__main__':unittest.main(verbosity=2)
