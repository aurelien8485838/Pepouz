#!/usr/bin/env python3
"""Offline operator safety and provisioning tests; no physical device claims."""
import importlib.util
import pathlib
import tempfile
import types
import unittest
from unittest.mock import patch, Mock

spec=importlib.util.spec_from_file_location("installer",pathlib.Path(__file__).with_name("install-j3-device-recipe.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class SetupTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=pathlib.Path(self.tmp.name)
        apk=root/"app.apk"
        apk.write_bytes(b"test APK snapshot")
        self.a=types.SimpleNamespace(apk=apk,apk_sha256=m.sha(apk),psl=root/"psl",
            psl_sha256="a"*64,output=root/"report.json")
        self.device=Mock()
        self.device.adb.return_value=""
        self.device.installed_apk_hash.return_value=self.a.apk_sha256
        self.acq=Mock()
        def acquire(psl,pin,out):
            out.mkdir()
            (out/"candidate.txt").write_bytes(b"synthetic test")
            (out/"ATTRIBUTION.txt").write_text("Synthetic attribution for tests",encoding="utf-8")
            return {"source_sha256":"b"*64,"candidate_sha256":m.sha(out/"candidate.txt"),
                    "conversion":{"candidate_domains":1},"redistribution_authorized":False}
        self.acq.acquire.side_effect=acquire
        self.calls=[]
        self.remote={}
        self.bad_transfer=False
        self.bad_package=False
        def run(*args,data=None,timeout=120):
            args=tuple(map(str,args))
            self.calls.append(args)
            if args[0]=="aapt":
                pkg="fr.pepouz.app" if self.bad_package else m.PKG
                return ("package: name='"+pkg+"' versionCode='35'\napplication-debuggable\n").encode()
            if args[0]=="openssl":
                pathlib.Path(args[args.index("-out")+1]).write_bytes(b"test ephemeral key")
            elif args[0]==m.sys.executable:
                dest=pathlib.Path(args[args.index("--output")+1])
                dest.mkdir()
                for n in m.FILES:(dest/n).write_bytes(n.encode())
            elif args[:3]==("adb","shell","-T"):
                name=args[-1].split("/")[-1].rstrip("'")
                self.remote[name]=data
            elif args[:2]==("adb","exec-out"):
                return b"corrupted" if self.bad_transfer else self.remote[args[-1].split("/")[-1]]
            return b""
        self.addCleanup(patch.stopall)
        patch.object(m,"load",side_effect=lambda n:self.device if n=="collect-j3-device" else self.acq).start()
        patch.object(m,"run",side_effect=run).start()

    def installed(self):
        return any(c[:2]==("adb","install") for c in self.calls)

    def test_valid(self):
        r=m.install(self.a)
        self.assertTrue(self.installed())
        self.assertEqual(r["status"],"INSTALLED_NOT_QUALIFIED")
        self.assertFalse(r["vpn_started"])
        self.assertEqual(r["source_attribution"],"Synthetic attribution for tests")
        self.assertFalse(r["source_review"]["redistribution_authorized"])
        self.assertTrue(any(c[:3]==("adb","install","--no-reinstall") for c in self.calls))
        self.assertFalse(r["operational_approval"])
        self.assertEqual(set(self.remote),set(m.FILES))
        self.assertTrue(self.a.output.is_file())
        self.assertTrue(any("files/live-ads-input/vpn-recipe-enabled" in c for c in self.calls))
        self.assertFalse(any("uninstall" in c or "-r" in c or "am" in c for c in self.calls))
    def test_candidate_changed(self):
        original=self.acq.acquire.side_effect
        def changed(psl,pin,out):
            result=original(psl,pin,out)
            (out/"candidate.txt").write_bytes(b"changed")
            return result
        self.acq.acquire.side_effect=changed
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertFalse(self.installed())
    def test_wrong_digest(self):
        self.a.apk_sha256="0"*64
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertFalse(self.calls)
        self.acq.acquire.assert_not_called()
    def test_production_package(self):
        self.bad_package=True
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertFalse(self.installed())
        self.acq.acquire.assert_not_called()
    def test_existing_package(self):
        self.device.adb.return_value="package:"+m.PKG
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertFalse(self.installed())
    def test_package_appears_during_preparation(self):
        self.device.adb.side_effect=["","package:"+m.PKG]
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertFalse(self.installed())
    def test_wrong_installed_apk(self):
        self.device.installed_apk_hash.return_value="0"*64
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertFalse(self.remote)
        self.assertFalse(self.a.output.exists())
    def test_transfer_failure(self):
        self.bad_transfer=True
        with self.assertRaises(ValueError):m.install(self.a)
        self.assertTrue(any("rm" in c for c in self.calls))
        self.assertFalse(any("touch" in c for c in self.calls))
        self.assertFalse(self.a.output.exists())
    def test_emulator_rejected(self):
        self.device.require_physical.side_effect=RuntimeError("emulator")
        with self.assertRaises(RuntimeError):m.install(self.a)
        self.acq.acquire.assert_not_called()
        self.assertFalse(self.installed())

if __name__=="__main__":unittest.main(verbosity=2)
