#!/usr/bin/env python3
import importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('d',Path(__file__).with_name('diagnose-j4-lean-smoke.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
N='a'*32;P='I/PepouzVpnProbe( 123): H4 '+N+' h4-protected '
class Diagnose(unittest.TestCase):
    def test_partial(self):
        text=P+'PASS 10.231.0.2 UDP example.com 15\n'+P+'FAIL\nE/PepouzVpnProbe( 123): java.net.SocketTimeoutException: hidden raw data\nE/PepouzVpnProbe( 124): NameNotFoundException'
        r=m.diagnose(text,N);self.assertEqual(r['status'],'PROBE_FAIL');self.assertEqual(r['failure_category'],'DNS_TIMEOUT');self.assertEqual(len(r['partial_passes']),1);self.assertNotIn('hidden raw data',str(r))
    def test_complete_and_invalid(self):
        text='\n'.join(P+'PASS '+' '.join(row)+' 1' for row in sorted(m.EXPECTED))+'\n'+P+'COMPLETE';self.assertEqual(m.diagnose(text,N)['status'],'REPORTED_COMPLETE');self.assertEqual(m.diagnose(P+'COMPLETE',N)['status'],'INVALID_TERMINAL');self.assertEqual(m.diagnose('',N)['status'],'NO_MARKER');self.assertEqual(m.diagnose(P+'PASS bad.example UDP example.com 1',N)['status'],'INVALID_MARKER')
if __name__=='__main__':unittest.main(verbosity=2)
