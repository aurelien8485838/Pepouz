from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import json
import unittest
from security_change_inventory import inventory

class SecurityChangeInventoryTest(unittest.TestCase):
    def fixture(self):
        return dict(date="2026-12-08",period_start="2026-12-08T00:00:00Z",
                    period_end="2026-12-08T12:00:00Z",complete=False,primary_added=[],
                    primary_removed=["example.com"],primary_count=10,community_added=[],
                    community_removed=[],community_count=20)
    def test_partial(self):
        r=inventory(json.dumps(self.fixture()).encode())
        self.assertFalse(r["complete"])
        self.assertFalse(r["admissible"])
        self.assertEqual(r["counts"]["primary_removed"],1)
        self.assertNotIn("example.com",json.dumps(r))
    def test_invalid(self):
        for k,v in [("primary_count",True),("complete",1),("primary_added",{}),("period_end","2026-12-07T00:00:00Z")]:
            x=self.fixture(); x[k]=v
            with self.assertRaises(ValueError): inventory(json.dumps(x).encode())
    def test_duplicates(self):
        with self.assertRaises(ValueError): inventory(b'{"date":1,"date":2}')
