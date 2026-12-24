import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("review",Path(__file__).with_name("review-j3-h4-physical.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Review(unittest.TestCase):
    def setUp(self):
        self.p={"schema":"pepouz-h4-physical-v1","status":"FIXED_H4_TUN_DIFFERENTIAL_PASS",
                "apk_sha256":m.APK,"probe_sha256":m.PROBE,"operational_approval":False,
                "network_independence_independently_verified":False,
                "unverified":["backup failover on physical network","general efficacy","endurance","battery"],"networks":[]}
        for label in ("wifi","mobile"):
            modes=[]
            for mode in m.MODES:
                nonce=f"{len(self.p['networks'])*3+len(modes):032x}"
                modes.append({"mode":mode,"status":"PASS","nonce":nonce,"records":[
                    {"server":s,"transport":t,"name":n,"latency_us":1000} for s,t,n in sorted(m.EXPECTED)]})
            self.p["networks"].append({"operator_declared_network":label,"modes":modes})
    def review(self):return m.review(json.dumps(self.p).encode())
    def test_pass(self):
        r=self.review()
        self.assertEqual(r["checks"],48);self.assertEqual(r["median_us"],1000)
        self.assertIs(r["operational_approval"],False)
    def test_wrong_hash(self):
        self.p["apk_sha256"]="0"*64
        with self.assertRaises(ValueError):self.review()
    def test_incomplete(self):
        self.p["networks"][0]["modes"].pop()
        with self.assertRaises(ValueError):self.review()
    def test_duplicate_nonce(self):
        modes=self.p["networks"][0]["modes"]
        modes[1]["nonce"]=modes[0]["nonce"]
        with self.assertRaises(ValueError):self.review()
    def test_duplicate_observation(self):
        rows=self.p["networks"][0]["modes"][0]["records"];rows[1]=copy.deepcopy(rows[0])
        with self.assertRaises(ValueError):self.review()
    def test_invalid_times(self):
        row=self.p["networks"][0]["modes"][0]["records"][0]
        for v in (True,-1,120000001,1.1):
            row["latency_us"]=v
            with self.assertRaises(ValueError):self.review()
    def test_wrong_order(self):
        self.p["networks"].reverse()
        with self.assertRaises(ValueError):self.review()
    def test_no_promotion(self):
        self.p["operational_approval"]=True
        with self.assertRaises(ValueError):self.review()
    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError):m.review(b'{"schema":"x","schema":"y"}')
if __name__=="__main__":unittest.main(verbosity=2)
