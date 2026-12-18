#!/usr/bin/env python3
import importlib.util,pathlib,unittest,tempfile,json
s=importlib.util.spec_from_file_location('m',pathlib.Path(__file__).with_name('qualify-private-vpn-owner.py'))
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
FIX='''VPNs:
  0: fr.bloquepub.app
    Active package name: fr.bloquepub.app
    Active vpn type: 1
    NetworkCapabilities: [Transports: VPN Capabilities: INTERNET]
    mVpnManagerEvent (most recent first):
      Active package name: malicious.history
  10: other.vpn
    Active package name: other.vpn
    Active vpn type: -1
    NetworkCapabilities: [Transports: WIFI]
'''
NET='NetworkAgentInfo{network{123} nc{[Transports: WIFI&VPN Capabilities: INTERNET]}}'
class Tests(unittest.TestCase):
    def test_owner(self):
        self.assertIs(m.parse_manager(FIX,'0')['verified'],True)
        self.assertIs(m.parse_manager(FIX,'10')['verified'],False)
        self.assertIsNone(m.parse_manager(FIX,'11')['verified'])
        self.assertIs(m.parse_manager(FIX.replace('fr.bloquepub.app','other.package'),'0')['verified'],False)
        self.assertIs(m.parse_manager(FIX.replace('type: 1','type: -1'),'0')['verified'],False)
        self.assertIsNone(m.parse_manager(FIX.replace('    Active vpn type: 1\n',''),'0')['verified'])
        self.assertIsNone(m.parse_manager(FIX.replace('    Active package name: fr.bloquepub.app','    Active package name: other'),'0')['verified'])
    def test_network(self):
        self.assertEqual(m.current_network_count(NET),1)
        self.assertEqual(m.current_network_count(NET+'\n'+NET),2)
        self.assertIsNone(m.current_network_count('history '+NET))
    def test_reboot(self):
        class Dev:
            def __init__(self):self.u=500
            def require_physical(self):pass
            def installed_apk_hash(self,p):return m.APK
            def adb(self,*a):
                if a==('get-serialno',):return 'not-exported'
                if a[-1]=='get-current-user':return '0'
                if a[-1]=='vpn_management':return FIX
                if a[-1]=='networks':return NET
                if a[-1]=='/proc/uptime':
                    u=self.u;self.u=60;return str(u)+' 1.0'
                raise AssertionError(a)
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'r.json'
            report=m.run(Dev(),p,lambda _: 'OUI')
            self.assertEqual(report['status'],'REPORTED_REBOOT_RECOVERY_OBSERVED')
            self.assertFalse(report['operational_approval'])
            self.assertNotIn('not-exported',p.read_text())
            self.assertEqual(report,json.loads(p.read_bytes()))
if __name__=='__main__':unittest.main()
