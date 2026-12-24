#!/usr/bin/env python3
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("e",Path(__file__).with_name("evaluate-heuristic-candidates.py"))
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
AT="2026-12-18T12:00:00Z"

def row(name,family="advertising",url_only=False):
    return {"domain":name,"family":family,"scope":"url-observation-only" if url_only else "exact-review-only",
            "source_ids":["adguard-dns"],"lineage_groups":["adguard-composite"],"signals":["category_vocabulary"],
            "priority":3,"category_hint":"ads-or-tracker","status":"OBSERVATION_ONLY" if url_only else "REVIEW_ONLY",
            "operational_approval":False}
def body(*rows): return b"".join((json.dumps(x)+"\n").encode() for x in rows)
def corpus(*rows):
    s=io.StringIO();w=csv.writer(s);w.writerow(e.q.FIELDS)
    for name,label,group,source,critical in rows:
        w.writerow([name,label,group,source,"ad-network" if label=="positive" else "legitimate",AT,critical])
    return s.getvalue().encode()

class Evaluation(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.psl=Path(tmp.name)/"psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\norg\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        self.pin=hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.body=body(row("ads.one.org"),row("negative.two.org"),row("obs.three.org",url_only=True))
        self.dev=corpus(("dev.other.org","negative","d0","ds0","0"))
        self.val=corpus(("ads.one.org","positive","v1","vs1","0"),("negative.two.org","negative","v2","vs2","1"),
                        ("obs.three.org","negative","v3","vs3","0"),("missed.four.org","positive","v4","vs4","0"))
    def eval(self,**kw):
        opts=dict(worklist=self.body,family="advertising",validation=self.val,development=self.dev,psl=self.psl,pin=self.pin,at=AT,
                  independence_attested=True,representativeness_attested=True)
        opts.update(kw);return e.evaluate(**opts)
    def test_exact_and_url_exclusion(self):
        r=self.eval();self.assertEqual(r["confusion"],{"tp":1,"fp":1,"tn":1,"fn":1})
        self.assertEqual(r["critical_false_positives"],1)
        self.assertFalse(r["statistical_review_candidate"])
        self.assertFalse(r["operational_approval"])
        self.assertNotIn("negative.two.org",json.dumps(r))
    def test_no_bounds_without_attestation(self):
        r=self.eval(independence_attested=False)
        self.assertIsNone(r["measurements"]["fpr"]["bound95"])
    def test_source_leakage_refused(self):
        r=self.eval(validation=self.val.replace(b"vs1",b"adguard-composite"))
        self.assertEqual(r["known_upstream_validation_rows"],1)
        self.assertIsNone(r["measurements"]["precision"]["bound95"])
    def test_group_leakage_refused(self):
        r=self.eval(development=corpus(("else.one.org","negative","d0","ds0","0")))
        self.assertFalse(r["independence_declared_and_structurally_consistent"])
    def test_duplicate_and_approval_rejected(self):
        with self.assertRaises(ValueError):e.names(body(row("x.org"),row("x.org")),"advertising")
        bad=row("x.org");bad["operational_approval"]=True
        with self.assertRaises(ValueError):e.names(body(bad),"advertising")

if __name__=="__main__":unittest.main(verbosity=2)
