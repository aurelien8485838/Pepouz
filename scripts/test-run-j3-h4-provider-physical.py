import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("provider",Path(__file__).with_name("run-j3-h4-provider-physical.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Provider(unittest.TestCase):
    def test_exact(self):self.assertTrue(m.verdict("\n".join(m.MARKERS)))
    def test_missing(self):self.assertFalse(m.verdict("\n".join(m.MARKERS[1:])))
    def test_failure(self):self.assertFalse(m.verdict("FAIL DNS\n"+"\n".join(m.MARKERS)))
    def test_duplicate(self):self.assertFalse(m.verdict(m.MARKERS[0]+"\n"+"\n".join(m.MARKERS)))
    def test_bad_terminal(self):self.assertFalse(m.verdict("\n".join(m.MARKERS)+"\nother"))
    def test_freshness(self):
        tokens=iter(["1:1:100","2:2:100","2:2:100"])
        def adb(*args):return next(tokens) if "stat" in args else "new report"
        self.assertEqual(m.fresh_report(adb,"1:1:100",sleep=lambda _:None),"new report")
    def test_racing_report(self):
        tokens=iter(["2:2:100","3:3:100"])
        def adb(*args):return next(tokens) if "stat" in args else "new report"
        with self.assertRaises(ValueError):m.fresh_report(adb,"1:1:100")
    def test_stale(self):
        ticks=iter([0,0,10])
        with self.assertRaises(ValueError):m.fresh_report(lambda *a:"1:1:100","1:1:100",seconds=5,sleep=lambda _:None,clock=lambda:next(ticks))
if __name__=="__main__":unittest.main(verbosity=2)
