#!/usr/bin/env python3
import importlib.util, io, unittest, zipfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('final',Path(__file__).with_name('verify-final-apk.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
CERT='a'*64
BADGING="package: name='fr.bloquepub.app' versionCode='36' versionName='2.0.0' platformBuildVersionName='15'"
BADGING += "\nsdkVersion:'26'\ntargetSdkVersion:'35'\n" + "\n".join(
    "uses-permission: name='android.permission."+p+"'" for p in (
        'INTERNET','ACCESS_NETWORK_STATE','FOREGROUND_SERVICE','FOREGROUND_SERVICE_SPECIAL_USE',
        'POST_NOTIFICATIONS','RECEIVE_BOOT_COMPLETED','REQUEST_INSTALL_PACKAGES'))
TREE="""  E: manifest (line=1)
    E: application (line=12)
      A: android:allowBackup(0x01010280)=(type 0x12)0x0
      A: android:usesCleartextTraffic(0x010104ec)=(type 0x12)0x0
      E: activity (line=13)
        A: android:name(0x01010003)="fr.bloquepub.app.MainActivity" (Raw: "fr.bloquepub.app.MainActivity")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
        E: intent-filter (line=14)
          E: action (line=14)
            A: android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")
      E: service (line=16)
        A: android:name(0x01010003)=".DnsVpn" (Raw: ".DnsVpn")
        A: android:permission(0x01010006)="android.permission.BIND_VPN_SERVICE" (Raw: "android.permission.BIND_VPN_SERVICE")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
      E: receiver (line=19)
        A: android:name(0x01010003)="BootReceiver" (Raw: "BootReceiver")
        A: android:exported(0x01010010)=(type 0x12)0x0
      E: receiver (line=20)
        A: android:name(0x01010003)=".QuickReceiver" (Raw: ".QuickReceiver")
        A: android:exported(0x01010010)=(type 0x12)0x0
      E: service (line=21)
        A: android:name(0x01010003)=".QuickTile" (Raw: ".QuickTile")
        A: android:permission(0x01010006)="android.permission.BIND_QUICK_SETTINGS_TILE" (Raw: "android.permission.BIND_QUICK_SETTINGS_TILE")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
      E: service (line=22)
        A: android:name(0x01010003)=".RefreshJob" (Raw: ".RefreshJob")
        A: android:permission(0x01010006)="android.permission.BIND_JOB_SERVICE" (Raw: "android.permission.BIND_JOB_SERVICE")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
      E: provider (line=23)
        A: android:name(0x01010003)=".ApkProvider" (Raw: ".ApkProvider")
        A: android:authorities(0x01010018)="fr.bloquepub.app.apk" (Raw: "fr.bloquepub.app.apk")
        A: android:exported(0x01010010)=(type 0x12)0x0
        A: android:grantUriPermissions(0x0101001b)=(type 0x12)0x0
        E: grant-uri-permission (line=24)
          A: android:pathPrefix(0x0101002b)="/update/" (Raw: "/update/")
"""
SIG='Verified using v2 scheme (APK Signature Scheme v2): true\nSigner #1 certificate SHA-256 digest: '+CERT+'\n'
class FinalBinary(unittest.TestCase):
    def test_identity(self):m.identity(BADGING,TREE,SIG,'2.0.0',36,CERT)
    def test_identity_rejects(self):
        for b,t,s in ((BADGING.replace("fr.bloquepub.app'","fr.bloquepub.app.experimental'"),TREE,SIG),(BADGING+'\napplication-debuggable',TREE,SIG),(BADGING,TREE+'    E: TestCenterActivity\n',SIG),(BADGING,TREE.replace('0x0\n','0xffffffff\n',1),SIG),(BADGING,TREE.splitlines()[0],SIG),(BADGING,TREE+'    A: android:testOnly(0x01010272)=(type 0x12)0xffffffff\n',SIG),(BADGING,TREE,SIG.replace(CERT,'b'*64)),(BADGING,TREE,SIG.replace('true','false'))):
            with self.subTest(b=b,t=t,s=s), self.assertRaises(ValueError):m.identity(b,t,s,'2.0.0',36,CERT)
    def test_permission_and_sdk_surface(self):
        for badging in (
            BADGING+"\nuses-permission: name='android.permission.READ_CONTACTS'",
            BADGING.replace("uses-permission: name='android.permission.INTERNET'",''),
            BADGING+"\nuses-permission: name='android.permission.INTERNET'",
            BADGING.replace("sdkVersion:'26'","sdkVersion:'25'"),
            BADGING.replace("targetSdkVersion:'35'","targetSdkVersion:'34'"),
        ):
            with self.subTest(badging=badging), self.assertRaises(ValueError):
                m.identity(badging,TREE,SIG,'2.0.0',36,CERT)
    def test_lean_surface(self):
        tree=TREE.replace('fr.bloquepub.app.apk','fr.bloquepub.app.experimental.lean.apk')
        m.manifest_surface(BADGING,tree,application_id='fr.bloquepub.app.experimental.lean')
        with self.assertRaises(ValueError):m.manifest_surface(BADGING,tree)
    def test_component_surface(self):
        for tree in (
            TREE.replace('android.permission.BIND_VPN_SERVICE','android.permission.INTERNET'),
            TREE.replace('android.permission.BIND_JOB_SERVICE','android.permission.INTERNET'),
            TREE.replace('fr.bloquepub.app.apk','fr.bloquepub.app.experimental.apk'),
            TREE.replace('android:grantUriPermissions(0x0101001b)=(type 0x12)0x0','android:grantUriPermissions(0x0101001b)=(type 0x12)0xffffffff'),
            TREE.replace('android:exported(0x01010010)=(type 0x12)0x0','android:exported(0x01010010)=(type 0x12)0xffffffff'),
            TREE.replace('android:exported(0x01010010)=(type 0x12)0xffffffff','android:exported(0x01010010)=(type 0x12)0x0'),
            TREE+'      E: activity (line=30)\n        A: android:name(0x01010003)=".Extra"\n        A: android:exported(0x01010010)=(type 0x12)0xffffffff\n',
            TREE.replace('E: receiver','E: activity-alias'),
            TREE.replace('/update/','/'),
            TREE.replace('android:pathPrefix(0x0101002b)','android:path(0x0101002b)'),
            TREE.replace('A: android:permission(0x01010006)="android.permission.BIND_VPN_SERVICE" (Raw: "android.permission.BIND_VPN_SERVICE")',''),
        ):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                m.identity(BADGING,tree,SIG,'2.0.0',36,CERT)
    def test_contents(self):
        files={name:('synthetic '+name).encode() for name in m.G3};pins={n:m.digest(b) for n,b in files.items()}
        def check(extra=None,change=None):
            blob=io.BytesIO()
            with zipfile.ZipFile(blob,'w') as z:
                for n,b in files.items():z.writestr('assets/'+n,b if n!=change else b'tampered')
                z.writestr('assets/RUST-NOTICES.txt','fixture');z.writestr('classes.dex',b'code')
                if extra:z.writestr(*extra)
            with zipfile.ZipFile(blob) as z:return m.contents(z,pins)
        self.assertEqual(check(),files)
        for name in files:
            with self.assertRaises(ValueError):check(change=name)
        for extra in ('assets/experimental-public.der','assets/recipe-ads-pin.txt','assets/key.pem','assets/signed-advertising-unknown.txt','assets/signed-security-public.der'):
            with self.assertRaises(ValueError):check((extra,b'fixture'))
        for marker in (b'PEPOUZE TEST REPORT v2',b'PEPOUZ TEST REPORT v2'):
            self.assertIn(marker,m.MARKERS)
            with self.assertRaises(ValueError):check(('classes2.dex',marker))
if __name__=='__main__':unittest.main(verbosity=2)
