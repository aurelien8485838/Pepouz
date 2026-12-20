#!/usr/bin/env python3
import importlib.util, pathlib, unittest, types
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('latency',ROOT/'qualify-private-092-latency.py')
l=importlib.util.module_from_spec(s);s.loader.exec_module(l)
NONCE='a'*32; PIN=l.PROBE_SHA
def lines():
    result=[]
    for i,(r,server,t,name,q) in enumerate(l.CASES):
        order='DT' if (i+r)%2==0 else 'TD'
        result.append(f'I/PepouzLatencyProbe( 123): LAT {NONCE} {i} {r} {server} {t} {name} {q} {order} {20000+i} {30000+i}')
    return result+[f'I/PepouzLatencyProbe( 123): LAT {NONCE} COMPLETE']
def log(rows=None):return '\n'.join(lines() if rows is None else rows)
def obs(t,boot='11111111-1111-1111-1111-111111111111'):
    return {'uptime_seconds':t,'boot_id':boot,'vpn_owner_observation':True,'vpn_network_count':1,'manager':{'verified':True,'reason':'CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT'}}
class Tests(unittest.TestCase):
    def test_complete(self):
        rows=l.decode(log(),NONCE);self.assertEqual(len(rows),32)
        self.assertEqual(len({(r['round'],r['virtual_server'],r['transport'],r['name'],r['qtype']) for r in rows}),32)
        self.assertEqual(sum(r['order']=='DT' for r in rows),16)
        self.assertEqual(l.summarize(rows)['overall']['paired_difference']['median_ms'],-10)
        self.assertEqual(l.summarize(rows)['fd42:4250::2-TCP']['protected_path']['count'],8)
    def test_incomplete(self):
        self.assertIsNone(l.decode(log(lines()[:-1]),NONCE))
        self.assertIsNone(l.decode(log().replace(NONCE,'c'*32),NONCE))
    def test_bad_rows(self):
        base=lines()
        for bad in [base[1:],base[:1]+base,base[:-2]+base[-1:],base[:-1]+[base[-1],base[-1]],
                    [base[0].replace('example.com','evil.invalid')]+base[1:],
                    [base[0].replace(' DT ',' TD ')]+base[1:],
                    [base[0].replace('20000','999999999')]+base[1:],
                    [base[0].replace('20000','-1')]+base[1:],
                    [base[0].replace(' 0 0 ',' 0 1 ')]+base[1:],
                    [base[0].replace('20000','FAIL')]+base[1:],
                    [base[-1].replace('COMPLETE','FAIL')]]:
            with self.subTest(bad=bad[0]),self.assertRaises(l.m.Refused):l.decode(log(bad),NONCE)
    def test_consent_before_adb(self):
        result=l.run(None,None,PIN,'Wi-Fi',lambda _:'NON')
        self.assertEqual(result['failure_stage'],'CONSENT');self.assertFalse(result['operational_approval'])
    def test_success_and_privacy(self):
        calls=[]
        def adb(*args):
            calls.append(args)
            if args[:2]==('shell','am'):
                return 'Status: ok'
            if args[:2]==('shell','pidof'):return '123'
            if args[0]=='logcat':return log()
            raise AssertionError(args)
        dev=types.SimpleNamespace(adb=adb,installed_apk_hash=lambda _:PIN)
        with patch.object(l.m,'bind_device',return_value='0'),patch.object(l.m,'observed',side_effect=[obs(10),obs(20)]),patch.object(l.secrets,'token_hex',return_value=NONCE):
            out=l.run(dev,None,PIN,'mobile',lambda _:'OUI')
        self.assertEqual(out['status'],'PAIRED_PATH_OBSERVATIONS_ONLY')
        self.assertNotIn('boot_id',out['before']);self.assertTrue(out['boot_id_compared'])
        self.assertFalse(out['threshold_evaluated']);self.assertFalse(out['incremental_dns_overhead_verified'])
        self.assertFalse(out['publication_authorized'])
        self.assertEqual(len(calls),4);self.assertIn(l.ACTIVITY,calls[1])
        self.assertEqual(l.review(out,PIN)['paired_observations'],32)
        out['rows'][0]['tunnel_us']+=1
        with self.assertRaises(l.m.Refused):l.review(out,PIN)
    def test_unreviewed_pin_refused_before_device(self):
        result=l.run(None,None,'b'*64,'Wi-Fi',lambda _:'OUI')
        self.assertEqual(result['failure_stage'],'CONSENT');self.assertEqual(result['error'],'PROBE_PIN_INVALID')
    def test_changed_probe(self):
        dev=types.SimpleNamespace(installed_apk_hash=lambda _:'0'*64)
        with patch.object(l.m,'bind_device',return_value='0'):
            out=l.run(dev,None,PIN,'Wi-Fi',lambda _:'OUI')
        self.assertEqual(out['failure_stage'],'IDENTITY')
    def test_source_scope(self):
        java=(ROOT.parent/'app/src/androidTest/java/fr/bloquepub/app/DnsLatencyProbeActivity.java').read_text()
        self.assertIn('https://security.cloudflare-dns.com/dns-query',java)
        self.assertIn('setInstanceFollowRedirects(false)',java)
        self.assertIn('Proxy.NO_PROXY',java)
        self.assertIn('if (!ACTION.equals',java)
        self.assertNotIn('HostnameVerifier',java);self.assertNotIn('TrustManager',java)
        self.assertNotIn('setAlwaysOnVpn',java);self.assertNotIn('getStringExtra("domain")',java)
if __name__=='__main__':unittest.main(verbosity=2)
