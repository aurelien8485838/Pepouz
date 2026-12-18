#!/usr/bin/env python3
"""Offline crypto and transport-state regressions. Only synthetic key/data."""
import datetime as dt
import hashlib
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import heuristic_state as s
import heuristic_state_github as g
import heuristic_lifecycle as life
KEY=bytes(range(32))
BASE=dt.datetime(2026,12,18,18,tzinfo=dt.timezone.utc)
def at(h):return (BASE+dt.timedelta(hours=h)).isoformat()
def slot(h):return life.stamp(at(h))//21600
def sources():
    return {"cert-polska":{"sha256":"a"*64,"clock":{"state":"UNKNOWN","published_utc":None}}}
def rows():
    return [{"domain":"lab.example.org","family":"security","scope":"exact-review-only","source_ids":["cert-polska"],
            "lineage_groups":["cert-polska-warning-list"],"signals":[],"priority":4,"category_hint":"phishing-warning",
            "status":"REVIEW_ONLY","operational_approval":False}]
class Fake:
    release_id=42
    def __init__(self):
        self.items=[];self.blobs={};self.next=1;self.private=True;self.draft=True;self.fail_delete=False;self.fail_verify=False;self.deleted=[]
    def repo(self):return {"full_name":g.REPO,"private":self.private,"visibility":"private" if self.private else "public","fork":False}
    def release(self):return {"id":42,"draft":self.draft,"tag_name":g.TAG,"published_at":None}
    def assets(self):return list(self.items)
    def upload(self,name,blob):
        sha=hashlib.sha256(blob).hexdigest();x={"id":self.next,"name":name,"digest":"sha256:"+sha,"size":len(blob),"state":"uploaded"}
        self.next+=1;self.items.append(x);self.blobs[x["id"]]=blob
        if self.fail_verify:self.blobs[x["id"]]=blob[:-1]+bytes([blob[-1]^1])
        return x
    def download(self,i):return self.blobs[i]
    def delete(self,i):
        if self.fail_delete:raise OSError("interruption")
        self.deleted.append(i);self.items=[a for a in self.items if a["id"]!=i];del self.blobs[i]

class State(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:",isolation_level=None);self.db.executescript(life.DDL);self.addCleanup(self.db.close)
        life.update(self.db,rows(),sources(),at(0),complete=True)
    def test_roundtrip(self):
        sealed,header=s.pack(self.db,KEY)
        self.assertNotIn(b"lab.example.org",sealed)
        d,h=s.restore(sealed,KEY,minimum_slot=slot(0),maximum_slot=slot(0));self.addCleanup(d.close)
        self.assertEqual(h,header);self.assertEqual(d.execute("SELECT * FROM candidates").fetchall(),self.db.execute("SELECT * FROM candidates").fetchall())
        second,_=s.pack(self.db,KEY);self.assertNotEqual(sealed,second)
    def test_tamper_and_wrong_key_reject_before_cipher(self):
        blob,_=s.pack(self.db,KEY)
        with patch.object(s,"cipher",side_effect=AssertionError("must authenticate before decryption")):
            for changed,key in ((blob[:-1]+bytes([blob[-1]^1]),KEY),(blob,bytes(reversed(KEY)))):
                with self.assertRaises(ValueError):s.unseal(changed,key)
    def test_old_or_future(self):
        blob,_=s.pack(self.db,KEY)
        for floor,ceil in ((slot(6),slot(12)),(0,slot(0)-1)):
            with self.assertRaises(ValueError):s.restore(blob,KEY,minimum_slot=floor,maximum_slot=ceil)
    def test_bad_logical_row(self):
        self.db.execute("UPDATE candidates SET present=0")
        with self.assertRaises(ValueError):s.pack(self.db,KEY)
    def test_key_format(self):
        with self.assertRaises(ValueError):s.master("00"*32)
        self.assertEqual(s.master(KEY.hex()),KEY)
    def advance(self,client,h,bootstrap=False):
        return g.advance(client,KEY,rows(),sources(),at(h),complete=True,minimum_slot=0 if bootstrap else slot(0),bootstrap=bootstrap)
    def test_remote_two_generations(self):
        c=Fake();self.advance(c,0,True);self.advance(c,6);r=self.advance(c,12)
        self.assertEqual([x.slot for x in g.inventory(c)],[slot(6),slot(12)])
        self.assertEqual(c.deleted,[1]);self.assertEqual(r["lifecycle"]["transitions"]["continued"],1)
        self.assertFalse(r["publication_authorized"])
    def test_missing_requires_explicit_bootstrap(self):
        c=Fake()
        with self.assertRaises(ValueError):self.advance(c,6)
        self.assertFalse(c.items)
    def test_public_or_published_refused(self):
        for attr in ("private","draft"):
            c=Fake();setattr(c,attr,False)
            with self.assertRaises(ValueError):self.advance(c,0,True)
            self.assertFalse(c.items)
    def test_interruption_recovery(self):
        c=Fake();self.advance(c,0,True);self.advance(c,6)
        c.fail_delete=True
        with self.assertRaises(OSError):self.advance(c,12)
        self.assertEqual(len(c.items),3)
        c.fail_delete=False
        r=self.advance(c,12);self.assertEqual(r["status"],"REMOTE_RESEARCH_HISTORY_ALREADY_UPDATED")
        self.assertEqual(len(c.items),2);self.assertEqual(c.deleted,[1])
    def test_bad_readback_no_deletion(self):
        c=Fake();self.advance(c,0,True);self.advance(c,6)
        c.fail_verify=True
        with self.assertRaises(ValueError):self.advance(c,12)
        self.assertEqual(len(c.items),3);self.assertEqual(c.deleted,[])
        c.fail_verify=False
        with self.assertRaises(ValueError):self.advance(c,18)
        self.assertEqual(c.deleted,[])
    def test_duplicate_slot_and_unexpected_file(self):
        c=Fake();self.advance(c,0,True)
        c.items.append(dict(c.items[0],id=99))
        with self.assertRaises(ValueError):g.inventory(c)
        c.items[1]["name"]="unrelated.txt"
        with self.assertRaises(ValueError):g.inventory(c)
    def test_incomplete_no_network_operations(self):
        c=Fake()
        with self.assertRaises(ValueError):g.advance(c,KEY,rows(),sources(),at(0),complete=False,minimum_slot=0,bootstrap=True)
        self.assertFalse(c.items)
    def test_same_slot_retry(self):
        c=Fake();self.advance(c,0,True);r=self.advance(c,0)
        self.assertEqual(r["status"],"REMOTE_RESEARCH_HISTORY_ALREADY_UPDATED");self.assertEqual(len(c.items),1)

if __name__=="__main__":unittest.main(verbosity=2)
