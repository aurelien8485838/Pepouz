#!/usr/bin/env python3
import copy
import datetime as dt
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import heuristic_lifecycle as h

AT="2026-12-18T18:00:00Z"
H="a"*64
J="b"*64
def at(hours):return (dt.datetime.fromisoformat(AT)+dt.timedelta(hours=hours)).isoformat()
def sources():
    return {s:{"sha256":H,"clock":{"state":"UNKNOWN","published_utc":None}} for s in h.SOURCE_IDS}
def row(name="login.example.org",family="security",scope="exact-review-only",src=None):
    if src is None:src=["cert-polska"] if family=="security" else ["adguard-dns"]
    hint="ads-or-tracker" if family=="advertising" else "phishing-warning-and-malware-list" if len(src)==2 else "phishing-warning" if "cert-polska" in src else "malware-list"
    return {"domain":name,"family":family,"scope":scope,"source_ids":src,"lineage_groups":sorted({h.SOURCE_GROUPS[x] for x in src}),
            "signals":[],"priority":4,"category_hint":hint,"status":"OBSERVATION_ONLY" if scope=="url-observation-only" else "REVIEW_ONLY","operational_approval":False}
def fresh(sid,time):
    s=sources();s[sid]["clock"]={"state":"DECLARED","published_utc":time};return s

class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:",isolation_level=None);self.db.executescript(h.DDL)
        self.addCleanup(self.db.close)
    def update(self,rows,hours,src=None,complete=True):
        return h.update(self.db,rows,src or sources(),at(hours),complete=complete)
    def test_clock_parsing(self):
        self.assertEqual(h.declared_urlhaus_clock(b"! Title: example\n! Updated: 2026-12-18T18:00:00Z\n||example.org^\n")["state"],"DECLARED")
        self.assertEqual(h.declared_urlhaus_clock(b"! Title: example\n")["state"],"UNKNOWN")
        for raw in (b"! Updated: nonsense\n",b"! Updated: 2026-02-31T18:00:00Z\n",b"! Updated: 2026-12-18T18:00:00Z\n! Updated: 2026-12-18T18:00:00Z\n"):
            self.assertEqual(h.declared_urlhaus_clock(raw)["state"],"INVALID")
    def test_category_ttl_boundary(self):
        r=row(src=["urlhaus-online"]);s=fresh("urlhaus-online",at(-24))
        x=h.evaluate(r,s,h.stamp(AT))
        self.assertEqual(x["state"],"SOURCE_CLOCK_EXPIRED")
        self.assertEqual(x["confidence_ceiling"],"C0")
        s=fresh("urlhaus-online",at(-23));x=h.evaluate(r,s,h.stamp(AT))
        self.assertEqual(x["state"],"RECENT_PUBLICATION_REVIEW_ONLY")
        self.assertEqual(x["confidence_ceiling"],"C1")
        s=fresh("urlhaus-online",at(1));self.assertEqual(h.evaluate(r,s,h.stamp(AT))["state"],"SOURCE_CLOCK_REFUSED")
    def test_correlation_not_independence(self):
        r=row(family="advertising",src=["adguard-dns","adguard-mobile"])
        self.assertEqual(h.evaluate(r,sources(),h.stamp(AT))["lineages"],1)
        result=h.summarize([r,row(src=["cert-polska","urlhaus-online"])],sources(),AT)
        self.assertEqual(result["confidence_ceilings"],{"C1":2})
        self.assertFalse(result["independence_attested"]);self.assertEqual(result["candidate_ready"],0)
    def test_url_never_candidate(self):
        x=h.evaluate(row(family="advertising",scope="url-observation-only"),sources(),h.stamp(AT))
        self.assertEqual(x["state"],"OBSERVATION_ONLY");self.assertEqual(x["confidence_ceiling"],"C0")
    def test_reject_inconsistent_claim(self):
        for k,v in (("operational_approval",True),("lineage_groups",["invented"]),("category_hint","ads-or-tracker"),("priority",10)):
            r=row();r[k]=v
            with self.assertRaises(ValueError):h.evaluate(r,sources(),h.stamp(AT))
    def test_transitions(self):
        a,b=row(),row("other.example.org")
        self.assertEqual(self.update([a,b],0)["transitions"],{"new":2,"withdrawn_from_observed_population":0})
        r=self.update([a],6);self.assertEqual(r["transitions"]["continued"],1);self.assertEqual(r["transitions"]["withdrawn_from_observed_population"],1)
        self.assertEqual(r["transitions"]["identical_source_snapshot_and_row"],1)
        r=self.update([a,b],12);self.assertEqual(r["transitions"]["reappeared_or_gap"],1)
        self.assertEqual(r["transitions"]["continued"],1)
        self.assertFalse(r["withdrawal_is_benign_verdict"])
    def test_changed_source_snapshot_not_promotion(self):
        a=row();self.update([a],0);s=sources();s["cert-polska"]["sha256"]=J
        r=self.update([a],6,s);self.assertEqual(r["transitions"]["source_snapshot_or_row_changed"],1);self.assertFalse(r["operational_approval"])
    def test_same_slot_and_incomplete_atomic(self):
        a=row();self.update([a],0)
        for args in (([],1,None,True),([],6,None,False)):
            with self.assertRaises(ValueError):self.update(*args)
        self.assertEqual(h.status(self.db,at(6))["observed_not_expired"],1)
    def test_duplicate_rollback(self):
        a=row();self.update([a],0)
        with self.assertRaises(sqlite3.IntegrityError):self.update([a,a],6)
        self.assertEqual(self.update([a],6)["transitions"]["continued"],1)
    def test_expiry_without_acquisition(self):
        self.update([row()],0)
        self.assertEqual(h.status(self.db,at(23))["observed_not_expired"],1)
        self.assertEqual(h.status(self.db,at(24))["observation_expired"],1)
        self.assertEqual(self.update([row()],24)["transitions"]["reappeared_or_gap"],1)
    def test_stale_source_never_withdraws_history(self):
        self.update([row()],0)
        with self.assertRaises(ValueError):self.update([],6,fresh("urlhaus-online",at(-30)))
        self.assertEqual(h.status(self.db,at(6))["observed_not_expired"],1)
    def test_population_collapse_rolls_back_all_cohorts(self):
        initial=[row(f"security-{i}.example.org") for i in range(2000)]
        initial += [row("ads.example.org",family="advertising")]
        self.update(initial,0)
        before=self.db.execute("SELECT * FROM candidates ORDER BY domain").fetchall()
        before_meta=self.db.execute("SELECT * FROM meta").fetchall()
        # 1000 lost exactly, even though a distinct cohort increases.
        changed=initial[:1000]+[row(f"ads-{i}.example.org",family="advertising") for i in range(1001)]
        with self.assertRaises(h.PopulationCollapse):
            self.update(changed,6)
        self.assertEqual(self.db.execute("SELECT * FROM candidates ORDER BY domain").fetchall(),before)
        self.assertEqual(self.db.execute("SELECT * FROM meta").fetchall(),before_meta)
        self.assertEqual(self.update(initial,6)["population"],2001)
    def test_population_moderate_withdrawal_still_tracked(self):
        initial=[row(f"security-{i}.example.org") for i in range(2000)]
        self.update(initial,0)
        result=self.update(initial[:1001],6)
        self.assertEqual(result["transitions"]["withdrawn_from_observed_population"],999)
    def test_retention_and_absent(self):
        self.update([row()],0);self.update([],6)
        self.assertEqual(h.status(self.db,at(6))["absent"],1)
        self.assertEqual(self.update([],31*24)["tracked"],0)
    def test_private_file_and_ci_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"history.sqlite"
            with patch.dict(os.environ,{"CI":"true"}):
                with self.assertRaises(ValueError):h.open_private(p)
            self.assertFalse(p.exists())
            with patch.dict(os.environ,{},clear=True):
                db=h.open_private(p);db.close()
                if os.name=="posix":self.assertEqual(p.stat().st_mode&0o777,0o600)
                (Path(tmp)/".git").mkdir()
                with self.assertRaises(ValueError):h.open_private(p)
    def test_public_aggregate_no_names(self):
        r=h.summarize([row()],sources(),AT);self.assertNotIn("login.example.org",str(r));self.assertEqual(r["population"],1)

if __name__=="__main__":unittest.main(verbosity=2)
