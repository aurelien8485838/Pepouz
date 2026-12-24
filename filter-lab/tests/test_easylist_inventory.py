from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import unittest
from easylist_inventory import inventory, MAX_BYTES

class EasylistInventoryTest(unittest.TestCase):
    def test_conservative(self):
        data=b"! comment\n||ads.example.com^\n||ads.example.com^\n@@||ads.example.com^\n||other.example.com^$third-party\n||host.example.com/path\nexample.com##.ad\n||127.0.0.1^\n||-bad.example.com^\n"
        r=inventory(data)
        self.assertEqual(r["unique_hosts"],1)
        self.assertEqual(r["counts"]["accepted_syntax"],2)
        self.assertEqual(r["counts"]["duplicates"],1)
        self.assertEqual(r["counts"]["unsupported"],4)
        self.assertEqual(r["counts"]["invalid_host"],2)
        self.assertFalse(r["admissible"])
    def test_bounds(self):
        with self.assertRaises(ValueError): inventory(b"x"*(MAX_BYTES+1))
        with self.assertRaises(UnicodeError): inventory(b"\xff")
    def test_no_scope_inference(self):
        r=inventory(b"||com.example^\n||example.com^\n")
        self.assertEqual(r["unique_hosts"],2)
        self.assertFalse(r["qualified"])
