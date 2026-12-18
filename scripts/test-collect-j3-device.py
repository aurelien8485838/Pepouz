#!/usr/bin/env python3
"""Offline regression tests for physical-device evidence collection."""
import importlib.util
import pathlib
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("collector", pathlib.Path(__file__).with_name("collect-j3-device.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

HASH = "a" * 64
PKG = m.PACKAGES[1]


class CollectorTests(unittest.TestCase):
    def test_pss_formats(self):
        self.assertEqual(m.pss("TOTAL PSS: 12345"), 12345)
        self.assertEqual(m.pss("  TOTAL  45678  9  8"), 45678)

    def test_ambiguous_or_zero_pss(self):
        for value in ("TOTAL PSS: 12345\nTOTAL PSS: 45678",
                      "  TOTAL  12345  9  8\n  TOTAL  45678  9  8",
                      "TOTAL PSS: 0"):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                m.pss(value)

    SUMMARY = ("App Summary\n Pss(KB) Rss(KB)\n"
               " Java Heap: 100 200\n Native Heap: 300 400\n Code: 500 600\n"
               " Stack: 10 20\n Graphics: 50 60\n Private Other: 70 80\n"
               " System: 900\n TOTAL PSS: 1930 TOTAL RSS: 2500")

    def test_pss_categories_select_pss_not_rss(self):
        self.assertEqual(m.pss_categories(self.SUMMARY),
                         {"java_heap":100,"native_heap":300,"code":500,"stack":10,
                          "graphics":50,"private_other":70,"system":900})

    def test_pss_categories_missing_or_ambiguous_is_none(self):
        for dump in ("TOTAL PSS: 12345", self.SUMMARY.replace("Pss(KB)", "Rss(KB)"),
                     self.SUMMARY.replace(" Graphics: 50 60", " Unknown: 50 60"),
                     self.SUMMARY.replace(" System: 900", " System: 900\n System: 901"),
                     self.SUMMARY + "\nApp Summary"):
            with self.subTest(dump=dump):
                self.assertIsNone(m.pss_categories(dump))

    def test_invalid_collection_parameters(self):
        for package, samples, interval, digest in (
            ("other.package", 1, 1, HASH), (PKG, 0, 1, HASH),
            (PKG, 61, 1, HASH), (PKG, 1, 0, HASH),
            (PKG, 1, 61, HASH), (PKG, 1, 1, "invalid")):
            with patch.object(m, "adb") as adb, self.assertRaises(ValueError):
                m.collect(package, samples, interval, digest)
            adb.assert_not_called()

    def test_missing_pss(self):
        with self.assertRaises(RuntimeError):
            m.pss("unavailable")

    def test_emulator_rejected(self):
        with patch.object(m, "adb", side_effect=["device", "1"]):
            with self.assertRaisesRegex(RuntimeError, "Emulator"):
                m.require_physical()

    def test_disconnected_rejected(self):
        with patch.object(m, "adb", return_value="offline"):
            with self.assertRaises(RuntimeError):
                m.require_physical()

    def test_apk_hash(self):
        with patch.object(m, "adb", side_effect=["package:/data/app/base.apk", HASH + "  /data/app/base.apk"]):
            self.assertEqual(m.installed_apk_hash(PKG), HASH)

    def test_split_or_unsafe_path_rejected(self):
        for value in ("package:/data/app/base.apk\npackage:/data/app/split.apk", "package:/data/app/;bad/base.apk"):
            with patch.object(m, "adb", return_value=value):
                with self.assertRaises(RuntimeError):
                    m.installed_apk_hash(PKG)

    def test_invalid_hash_output(self):
        with patch.object(m, "adb", side_effect=["package:/data/app/base.apk", "invalid"]):
            with self.assertRaises(RuntimeError):
                m.installed_apk_hash(PKG)

    def test_collect(self):
        with patch.object(m, "require_physical"), patch.object(m, "installed_apk_hash", return_value=HASH), patch.object(m, "adb", side_effect=["35", "arm64-v8a", " versionCode=42", "123", "TOTAL PSS: 20000", "123", "TOTAL PSS: 25000"]), patch.object(m.time, "sleep"):
            report = m.collect(PKG, 2, 1, HASH)
        self.assertEqual(report["pss_max_kib"], 25000)
        self.assertEqual(report["pss_min_kib"], 20000)
        self.assertEqual(report["pss_median_kib"], 22500)
        self.assertEqual(report["apk_sha256"], HASH)
        self.assertEqual(report["status"], "OBSERVATIONS_ONLY")
        self.assertIn("battery impact", report["unverified"])

    def test_cpu_exact_process(self):
        self.assertEqual(m.process_cpu("  3.2% 12/"+PKG+": 2% user\n 99% 22/"+PKG+".test: 99% user", PKG), 3.2)
        self.assertEqual(m.process_cpu("  135% 12/"+PKG+": 130% user", PKG), 135)
        self.assertIsNone(m.process_cpu("  8% 12/"+PKG+".test: 8% user", PKG))
        self.assertIsNone(m.process_cpu("  8% 12/"+PKG+": 8% user\n 9% 13/"+PKG+": 9% user", PKG))

    def test_battery_context(self):
        self.assertEqual(m.battery_state(" level: 50\n scale: 100\n temperature: 320\n voltage: 4000\n status: 2"),
                         {"level":50,"scale":100,"temperature_tenths_c":320,"voltage_mv":4000,"android_status":2})
        self.assertIsNone(m.battery_state("level: 100\nscale: 0"))
        self.assertIsNone(m.battery_state("level: 101\nscale: 100"))

    def test_extended(self):
        battery="level: 90\nscale: 100\nstatus: 2"
        with patch.object(m,"require_physical"),patch.object(m,"installed_apk_hash",return_value=HASH),patch.object(m,"adb",side_effect=["35","arm64-v8a","versionCode=42",battery,"123",f"** MEMINFO in pid 123 [{PKG}] **\nTOTAL PSS: 20000","123"," 4.5% 123/"+PKG+": 4% user",battery,"123"]):
            result=m.collect(PKG,1,1,HASH,True)
        self.assertEqual(result["schema"],"pepouz-j3-device-v3")
        self.assertEqual(result["extended"]["cpu_percent_samples"],[4.5])
        self.assertEqual(result["extended"]["pss_category_kib_samples"],[None])
        self.assertEqual(result["extended"]["battery_device_start"]["level"],90)
        self.assertIn("battery impact",result["unverified"])

    def test_extended_categories_same_dump(self):
        with patch.object(m,"require_physical"),patch.object(m,"installed_apk_hash",return_value=HASH),patch.object(m,"adb",side_effect=["35","arm64-v8a","versionCode=42","unknown","123",f"** MEMINFO in pid 123 [{PKG}] **\n"+self.SUMMARY,"123","unknown","unknown","123"]):
            result=m.collect(PKG,1,1,HASH,True)
        self.assertEqual(result["pss_kib"],[1930])
        self.assertEqual(result["extended"]["pss_category_kib_samples"][0]["native_heap"],300)

    def test_extended_restart(self):
        with patch.object(m,"require_physical"),patch.object(m,"installed_apk_hash",return_value=HASH),patch.object(m,"adb",side_effect=["35","arm64-v8a","versionCode=42","unknown","123",f"** MEMINFO in pid 123 [{PKG}] **\nTOTAL PSS: 20000","456"]):
            with self.assertRaisesRegex(RuntimeError,"restarted"):
                m.collect(PKG,1,1,HASH,True)

    def test_extended_rejects_wrong_or_aggregate_process_header(self):
        for dump in ('TOTAL PSS: 20000', '** MEMINFO in pid 456 ['+PKG+'] **\nTOTAL PSS: 20000',
                     '** MEMINFO in pid 123 [other.package] **\nTOTAL PSS: 20000',
                     ('** MEMINFO in pid 123 ['+PKG+'] **\n')*2+'TOTAL PSS: 20000'):
            with self.subTest(dump=dump), patch.object(m,"require_physical"), patch.object(m,"installed_apk_hash",return_value=HASH), patch.object(m,"adb",side_effect=["35","arm64-v8a","versionCode=42","unknown","123",dump]) as a:
                with self.assertRaisesRegex(RuntimeError,"process header"):
                    m.collect(PKG,1,1,HASH,True)
                a.assert_any_call("shell","dumpsys","meminfo","123")

    def test_optional_unavailable(self):
        with patch.object(m,"adb",side_effect=RuntimeError("unavailable")):
            self.assertIsNone(m.optional_observation(m.battery_state,"shell","dumpsys","battery"))

    def test_wrong_apk(self):
        with patch.object(m, "require_physical"), patch.object(m, "adb", side_effect=["35", "arm64-v8a", " versionCode=42"]), patch.object(m, "installed_apk_hash", return_value="b" * 64):
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                m.collect(PKG, 1, 1, HASH)

    def test_changed_apk(self):
        with patch.object(m, "require_physical"), patch.object(m, "adb", side_effect=["35", "arm64-v8a", " versionCode=42", "123", "TOTAL PSS: 20000"]), patch.object(m, "installed_apk_hash", side_effect=[HASH, "b" * 64]):
            with self.assertRaisesRegex(RuntimeError, "changed"):
                m.collect(PKG, 1, 1, HASH)


if __name__ == "__main__":
    unittest.main(verbosity=2)
