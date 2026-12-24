import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from confidence import operational_status

class OperationalStatusTest(unittest.TestCase):
    def test_single_review(self):
        self.assertEqual(operational_status([(1,)],[]),'reviewed_source_candidate')
    def test_no_evidence(self):
        self.assertEqual(operational_status([],[]),'insufficient_evidence')
    def test_conflict_prevails(self):
        self.assertEqual(operational_status([(1,),(2,)],[{'id':1}]),'quarantine')
