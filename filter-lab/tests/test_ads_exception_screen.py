from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import unittest
from ads_exception_screen import screen, exceptions

class AdsExceptionScreenTest(unittest.TestCase):
    def test_hierarchy_and_context(self):
        data=b"||ads.example.com^\n||tracker.example.net^\n||safe.example.org^\n"
        allow=b"@@||example.com^$third-party\n@@||child.tracker.example.net/path\n@@/complex.*rule/\n"
        r=screen(data,data,[allow])
        self.assertEqual(r["conflicts"],2)
        self.assertEqual(r["remaining_for_review"],1)
        self.assertEqual(r["unresolved_exception_rows"],1)
        self.assertFalse(r["admissible"])
    def test_label_boundary(self):
        r=screen(b"||badexample.com^",b"||badexample.com^",[b"@@||example.com^"])
        self.assertEqual(r["conflicts"],0)
    def test_missing_sources(self):
        with self.assertRaises(ValueError): screen(b"",b"",[])
    def test_case(self):
        self.assertEqual(exceptions(b"@@||EXAMPLE.COM^")[0],{"example.com"})
