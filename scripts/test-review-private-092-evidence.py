#!/usr/bin/env python3
import importlib.util,pathlib,unittest,copy
s=importlib.util.spec_from_file_location('review',pathlib.Path(__file__).with_name('review-private-092-evidence.py'))
r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
A='11111111-1111-1111-1111-111111111111'
B='22222222-2222-2222-2222-222222222222'
def obs(t,boot=None):
    v={'uptime_seconds':t,'vpn_owner_observation':True,'vpn_network_count':1,'manager':{'reason':'CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT','verified':True},'always_on_matches_candidate':False}
    if boot:v['boot_id']=boot
    return v
def row(n,t,i,boot=None):
    return {'network':n,'nonce':str(i)*32,'status':'PASS','operator_declared_network':True,'before':obs(t,boot),'after':obs(t+1,boot),'records':[dict(server=s,transport=t,name=n,latency_us=1000) for s,t,n in sorted(r.m.EXPECTED)]}
def fixture():
    base=dict(apk_sha256=r.APK,source_unsigned_sha256=r.UNSIGNED,signer_sha256=r.m.CERT,signing_report_sha256=r.SIGNING,probe_sha256=r.m.PROBE_SHA,version='0.9.2',version_code=39,local_binary_reverified=True,operational_approval=False,publication_authorized=False)
    first=dict(base,schema='pepouz-private-0.9.2-physical-v2',status='INCOMPLETE_OR_FAIL',failure_stage='REBOOT',initial=obs(100),dns=[row('Wi-Fi',101,1),row('mobile',103,2)],memory=[],visual={k:True for k in r.m.VISUAL})
    for i,(phase,limit) in enumerate((('foreground',100),('background-vpn',75))):
        first['memory'].append(dict(phase=phase,operator_declared_phase=True,phase_independently_verified=False,before=obs(105+i*2),after=obs(106+i*2),threshold_mib=limit,median_mib=50.0,median_below_admission=True,observations=dict(apk_sha256=r.APK,version_code=39,pss_kib=[51200]*5,extended={'process_continuity_at_samples':True})))
    post=dict(base,schema='pepouz-private-0.9.2-physical-v3',status='REPORTED_POSTBOOT_DNS_PASS',scope='postboot-only',initial=obs(1000,A),reboot=dict(before=obs(1001,A),after=obs(86,B),status='OBSERVED',operator_declared_no_manual_app_launch=True),dns=[row('postboot',121,3,B)],memory=[],visual={},final=obs(126,B))
    return first,post
class T(unittest.TestCase):
    def test_complete_complementary(self):
        x=r.review(*fixture());self.assertEqual(x['dns_checks'],36);self.assertFalse(x['operational_approval']);self.assertFalse(x['publication_authorized'])
    def test_no_mutation(self):
        f=fixture();snapshot=copy.deepcopy(f);r.review(*f);self.assertEqual(f,snapshot)
    def test_negative_cases(self):
        for change in (
            lambda a,b:a.update(apk_sha256='0'*64),lambda a,b:b.update(probe_sha256='0'*64),
            lambda a,b:b.update(publication_authorized=True),lambda a,b:b.update(signing_report_sha256='e'*64),
            lambda a,b:a.update(failure_stage='DEVICE'),lambda a,b:a['dns'][0]['records'].pop(),
            lambda a,b:a['dns'][0]['records'].__setitem__(0,a['dns'][0]['records'][1]),
            lambda a,b:b['dns'][0].update(nonce=a['dns'][0]['nonce']),
            lambda a,b:b['reboot']['after'].update(boot_id=A),
            lambda a,b:b['dns'][0]['after'].update(boot_id=A),
            lambda a,b:b['reboot'].update(operator_declared_no_manual_app_launch=False),
            lambda a,b:b['final'].update(vpn_owner_observation=False),
            lambda a,b:a['memory'][0]['observations'].update(pss_kib=[200000]*5),
            lambda a,b:a['visual'].update(onboarding=False),
            lambda a,b:a['dns'][0]['before'].update(uptime_seconds=float('nan')),
            lambda a,b:b['reboot']['after'].update(vpn_network_count=True),
            lambda a,b:b['initial'].update(boot_id=B)):
            f=fixture();change(*f)
            with self.subTest(change=change),self.assertRaises(ValueError):r.review(*f)
if __name__=='__main__':unittest.main(verbosity=2)
