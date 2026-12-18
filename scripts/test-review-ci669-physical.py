#!/usr/bin/env python3
import copy, importlib.util, pathlib, unittest
s=importlib.util.spec_from_file_location('r',pathlib.Path(__file__).with_name('review-ci669-physical.py'))
r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
def base(k):return dict(apk_sha256=r.APK,schema=r.SCHEMAS[k],operational_approval=False,publication_authorized=False)
def active(u):return dict(vpn_owner_observation=True,vpn_network_count=1,manager=dict(reason='CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT',verified=True),uptime_seconds=u)
def fixture():
    p=base('performance');p.update(status='OBSERVATIONS_COLLECTED',installed_identity_verified=True,no_dns_repeated=True,observations=[])
    for phase,threshold in [('foreground',100),('background-vpn',75)]:
        p['observations'].append(dict(phase=phase,status='COMPLETE',process_continuity_at_samples=True,operator_declared_phase=True,phase_independently_verified=False,pss_kib=[50000]*5,median_kib=50000,max_kib=50000,admission_mib=threshold,median_below_admission=True))
    f=base('reboot_failure');f.update(status='REBOOT_RECOVERY_UNCONFIRMED',reboot_observed=True,before=active(1000),after=dict(vpn_network_count=0))
    b=base('reboot');b.update(status='REPORTED_REBOOT_RECOVERY_OBSERVED',reboot_observed=True,operator_declared_no_manual_app_launch=True,before=active(500),after=active(61))
    d=base('postboot');d.update(status='POSTBOOT_PROTECTED_SMOKE_PASS',probe_sha256=r.PROBE,nonce='a'*32,before=dict(active(80),android_always_on_matches_candidate=True),after=dict(active(89),android_always_on_matches_candidate=True),records=[dict(server=s,transport=t,name=n,latency_us=1000) for s,t,n in sorted(r.EXPECTED)])
    return p,f,b,d
class T(unittest.TestCase):
    def test_positive(self):
        x=r.review(*fixture());self.assertEqual(x['postboot_checks'],12);self.assertFalse(x['operational_approval']);self.assertFalse(x['publication_authorized'])
    def test_disqualifying(self):
        for i,k,v in [(0,'installed_identity_verified',False),(1,'status','OTHER'),(2,'operator_declared_no_manual_app_launch',False),(3,'probe_sha256','0'*64),(3,'publication_authorized',True)]:
            f=fixture();f[i][k]=v
            with self.assertRaises(ValueError):r.review(*f)
    def test_duplicate(self):
        f=fixture();f[3]['records'][-1]=f[3]['records'][0]
        with self.assertRaises(ValueError):r.review(*f)
    def test_memory(self):
        f=fixture();f[0]['observations'][1]['pss_kib']=[80000]*5
        with self.assertRaises(ValueError):r.review(*f)
    def test_owner(self):
        f=fixture();f[3]['after']['vpn_owner_observation']=None
        with self.assertRaises(ValueError):r.review(*f)
    def test_keys(self):
        with self.assertRaises(ValueError):r.unique([('a',1),('a',2)])
if __name__=='__main__':unittest.main()
