#!/usr/bin/env python3
import importlib.util,tempfile,unittest,json
from pathlib import Path
spec=importlib.util.spec_from_file_location('smoke',Path(__file__).with_name('run-j4-lean-smoke.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
NONCE='a'*32
class Device:
    def require_physical(self):pass
    def installed_apk_hash(self,p):return m.APK if p==m.PACKAGE else m.PROBE_SHA
    def adb(self,*a):return '123'
class H4:
    def __init__(self):self.calls=[];self.actual=m.load('run-j3-h4-physical')
    def command(self,*a):
        self.calls.append(a)
        if a[1]=='logcat':return ('\n'.join('I/PepouzVpnProbe(  123): H4 '+NONCE+' '+m.MODE+' PASS '+ ' '.join(x)+' 123' for x in sorted(self.actual.EXPECTED))+'\nI/PepouzVpnProbe(  123): H4 '+NONCE+' '+m.MODE+' COMPLETE').encode()
        return b''
    def verdict(self,*a):return self.actual.verdict(*a)
class Smoke(unittest.TestCase):
    def test_exact_package_only_protected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'r.json';h=H4();r=m.run(Device(),h,p,True,NONCE);self.assertEqual(r['status'],'REPORTED_PROTECTED_SMOKE_PASS');self.assertEqual(len(r['records']),8);self.assertFalse(r['vpn_owner_independently_verified']);self.assertFalse(r['operational_approval']);self.assertEqual(r,json.loads(p.read_bytes()));self.assertTrue(all('h4-standard' not in a for a in h.calls));self.assertTrue(all('install' not in a for a in h.calls))
    def test_wrong_apk_refused_before_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Device();d.installed_apk_hash=lambda _: '0'*64;h=H4()
            with self.assertRaises(ValueError):m.run(d,h,Path(tmp)/'r.json',True,NONCE)
            self.assertEqual(h.calls,[])
if __name__=='__main__':unittest.main(verbosity=2)
