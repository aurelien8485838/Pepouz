import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from production import operational_gate

class OperationalProductionTest(unittest.TestCase):
    def fixture(self):
        return ([{'operational_status_v12':'reviewed_source_candidate'}],
                {'gates':dict(no_conflicts=True,no_critical_fp=True,no_positive_regression=True,comparison_available=True,current_positive_labels=True,statistical_bounds=False,representativeness_attested=True,independence_candidate=True),
                 'overlap':{'domain':0,'source_group':0},'confusion':dict(tp=1,tn=1,fp=0,fn=1)})
    def test_recipe_without_statistical_target(self):
        d,r=self.fixture()
        self.assertTrue(operational_gate(d,r))
    def test_legacy_report_without_regression_gate_is_refused(self):
        d,r=self.fixture()
        del r['gates']['no_positive_regression']
        self.assertFalse(operational_gate(d,r))
    def test_refusals(self):
        for k in ('no_conflicts','no_critical_fp','no_positive_regression','comparison_available','current_positive_labels','representativeness_attested','independence_candidate'):
            d,r=self.fixture(); r['gates'][k]=False
            self.assertFalse(operational_gate(d,r))
        for k,v in [('tp',0),('tn',0),('fp',1)]:
            d,r=self.fixture(); r['confusion'][k]=v
            self.assertFalse(operational_gate(d,r))
        d,r=self.fixture(); r['overlap']['source_group']=1
        self.assertFalse(operational_gate(d,r))
        d,r=self.fixture(); d[0]['operational_status_v12']='quarantine'
        self.assertFalse(operational_gate(d,r))
        self.assertFalse(operational_gate([],r))
