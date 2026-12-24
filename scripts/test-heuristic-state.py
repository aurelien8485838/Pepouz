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
    release_id=g.RELEASE_ID
    def __init__(self):
        self.items=[];self.blobs={};self.next=1;self.private=True;self.draft=True;self.pages=False;self.archived=False;self.disabled=False;self.fail_delete=False;self.fail_verify=False;self.deleted=[];self.repo_id=g.REPO_ID;self.draft_id=g.RELEASE_ID;self.anchor=None
    def repo(self):return {"id":self.repo_id,"full_name":g.REPO,"private":self.private,"visibility":"private" if self.private else "public","fork":False,"has_pages":self.pages,"archived":self.archived,"disabled":self.disabled}
    def release(self):return {"id":self.draft_id,"draft":self.draft,"tag_name":g.TAG,"name":"Filter Lab encrypted state (unpublished)","body":"Reserved for encrypted state backups. Never publish this draft.","prerelease":False,"published_at":None}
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
        anchor=client.anchor
        result=g.advance(client,KEY,rows(),sources(),at(h),complete=True,
                         minimum_slot=0 if bootstrap else anchor["slot"] if anchor else slot(0),
                         bootstrap=bootstrap,checkpoint_sha256=None if bootstrap or not anchor else anchor["encrypted_sha256"])
        client.anchor=result
        return result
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
    def test_pages_archived_or_disabled_target_refused(self):
        for attr in ("pages","archived","disabled"):
            c=Fake();setattr(c,attr,True)
            with self.assertRaises(ValueError):self.advance(c,0,True)
            self.assertFalse(c.items)
    def test_remote_collapse_no_upload_or_deletion(self):
        c=Fake()
        corpus=[dict(rows()[0],domain=f"state-{i}.example.org") for i in range(2000)]
        a=g.advance(c,KEY,corpus,sources(),at(0),complete=True,minimum_slot=0,bootstrap=True)
        before=list(c.items)
        with self.assertRaises(life.PopulationCollapse):
            g.advance(c,KEY,corpus[:1000],sources(),at(6),complete=True,minimum_slot=slot(0),checkpoint_sha256=a["encrypted_sha256"])
        self.assertEqual(c.items,before)
        self.assertFalse(c.deleted)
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

    def test_exact_checkpoint_and_interrupted_descendant(self):
        c=Fake();a=self.advance(c,0,True)
        b=g.advance(c,KEY,rows(),sources(),at(6),complete=True,minimum_slot=slot(0),checkpoint_sha256=a["encrypted_sha256"])
        self.assertTrue(b["independent_rollback_anchor_verified"])
        # If publishing the report failed, anchor is still A. Preserve A and
        # report B first, rather than deleting the only known anchor.
        recovered=g.advance(c,KEY,rows(),sources(),at(12),complete=True,minimum_slot=slot(0),checkpoint_sha256=a["encrypted_sha256"])
        self.assertEqual(recovered["status"],"REMOTE_RESEARCH_HISTORY_RECOVERED")
        self.assertEqual(recovered["slot"],slot(6))
        self.assertEqual(len(c.items),2);self.assertEqual(c.deleted,[])
        nxt=g.advance(c,KEY,rows(),sources(),at(18),complete=True,minimum_slot=slot(6),checkpoint_sha256=b["encrypted_sha256"])
        self.assertEqual(nxt["slot"],slot(18));self.assertEqual(c.deleted,[1])
    def test_checkpoint_mismatch_refused_without_write(self):
        c=Fake();self.advance(c,0,True)
        with self.assertRaises(ValueError):
            g.advance(c,KEY,rows(),sources(),at(6),complete=True,minimum_slot=slot(0),checkpoint_sha256="b"*64)
        self.assertEqual(len(c.items),1);self.assertFalse(c.deleted)
    def test_authenticated_parent_mismatch_is_refused(self):
        c=Fake();a=self.advance(c,0,True)
        life.update(self.db,rows(),sources(),at(6),complete=True)
        sealed,_=s.pack(self.db,KEY,parent_sha256="b"*64)
        sha=hashlib.sha256(sealed).hexdigest();c.upload(f"history-{slot(6)}-{sha}.bin",sealed)
        with self.assertRaises(ValueError):
            g.advance(c,KEY,rows(),sources(),at(12),complete=True,minimum_slot=slot(0),checkpoint_sha256=a["encrypted_sha256"])
        self.assertFalse(c.deleted);self.assertEqual(len(c.items),2)

    def test_actual_target_identity(self):
        for attr in ("repo_id","draft_id"):
            c=Fake();setattr(c,attr,1)
            with self.assertRaises(ValueError):self.advance(c,0,True)
            self.assertFalse(c.items)
        with self.assertRaises(ValueError):g.GitHub("github_pat_"+"a"*32,42)
    def test_backend_requires_anchor(self):
        c=Fake();self.advance(c,0,True)
        with self.assertRaises(ValueError):
            g.advance(c,KEY,rows(),sources(),at(6),complete=True,minimum_slot=slot(0))
        self.assertEqual(len(c.items),1)
    def test_inspection_no_writes_and_no_claim_of_rollback_proof(self):
        c=Fake()
        with patch.object(c,"upload",side_effect=AssertionError("write")),patch.object(c,"delete",side_effect=AssertionError("delete")):
            r=g.inspect_history(c,KEY,at(0))
            self.assertEqual(r["status"],"EMPTY_READ_ONLY")
            self.assertFalse(r["write_permission_verified"])
        a=self.advance(c,0,True);b=self.advance(c,6)
        before=list(c.items)
        with patch.object(c,"upload",side_effect=AssertionError("write")),patch.object(c,"delete",side_effect=AssertionError("delete")):
            r=g.inspect_history(c,KEY,at(6))
            self.assertEqual(r["status"],"AUTHENTICATED_UNANCHORED")
            self.assertFalse(r["independent_anchor_present"])
            r=g.inspect_history(c,KEY,at(6),anchor_slot=a["slot"],anchor_sha256=a["encrypted_sha256"])
            self.assertEqual(r["status"],"AUTHENTICATED_ANCHORED")
            self.assertEqual(r["generations"][-1]["sha256"],b["encrypted_sha256"])
            with self.assertRaises(ValueError):g.inspect_history(c,KEY,at(6),anchor_slot=a["slot"],anchor_sha256="b"*64)
            with self.assertRaises(ValueError):g.inspect_history(c,bytes(reversed(KEY)),at(6))
        self.assertEqual(c.items,before)
    def test_inspection_rejects_bad_ancestry(self):
        c=Fake();self.advance(c,0,True)
        life.update(self.db,rows(),sources(),at(6),complete=True)
        sealed,_=s.pack(self.db,KEY,parent_sha256="b"*64)
        sha=hashlib.sha256(sealed).hexdigest();c.upload(f"history-{slot(6)}-{sha}.bin",sealed)
        with self.assertRaises(ValueError):g.inspect_history(c,KEY,at(6))
        self.assertFalse(c.deleted)
    def test_inspection_interruption_read_only(self):
        c=Fake();self.advance(c,0,True);a=self.advance(c,6)
        c.fail_delete=True
        with self.assertRaises(OSError):self.advance(c,12)
        r=g.inspect_history(c,KEY,at(12),anchor_slot=a["slot"],anchor_sha256=a["encrypted_sha256"])
        self.assertEqual(r["status"],"INTERRUPTION_REVIEW_REQUIRED")
        self.assertEqual(len(c.items),3)
        self.assertFalse(c.deleted)

    def test_operator_inspection_refuses_noninteractive_and_ci(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location("inspect_state",Path(__file__).with_name("inspect-filter-lab-state.py"))
        operator=importlib.util.module_from_spec(spec);spec.loader.exec_module(operator)
        for env,tty in (({},False),({"CI":"true"},True)):
            with patch.dict(operator.os.environ,env,clear=True),patch.object(operator.sys.stdin,"isatty",return_value=tty),patch.object(operator.getpass,"getpass") as prompt:
                with self.assertRaises(SystemExit) as exc:operator.main(["--allow-network"])
                self.assertEqual(exc.exception.code,2);prompt.assert_not_called()
    def test_operator_inspection_never_prints_credential(self):
        import importlib.util,io,contextlib
        spec=importlib.util.spec_from_file_location("inspect_state",Path(__file__).with_name("inspect-filter-lab-state.py"))
        operator=importlib.util.module_from_spec(spec);spec.loader.exec_module(operator)
        c=Fake();secret="github_pat_"+"synthetic"*4
        stdout=io.StringIO()
        with patch.dict(operator.os.environ,{},clear=True),patch.object(operator.sys.stdin,"isatty",return_value=True),patch.object(operator.getpass,"getpass",side_effect=[secret,KEY.hex()]),patch.object(operator.remote,"GitHub",return_value=c),contextlib.redirect_stdout(stdout):
            self.assertEqual(operator.main(["--allow-network"]),0)
        self.assertIn("EMPTY_READ_ONLY",stdout.getvalue())
        self.assertNotIn(secret,stdout.getvalue());self.assertNotIn(KEY.hex(),stdout.getvalue())
        self.assertFalse(c.items)


    def preflight_module(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location("preflight",Path(__file__).with_name("preflight-filter-lab-state.py"))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        env={"GITHUB_ACTIONS":"true","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REPOSITORY":module.REPO,"GITHUB_REF":"refs/heads/main",
             "GITHUB_WORKFLOW_REF":module.WORKFLOW,"PEPOUZ_FILTER_STATE_KEY":KEY.hex(),
             "PEPOUZ_STATE_TOKEN":"github_pat_"+"synthetic"*4,
             "PEPOUZ_STATE_RELEASE_ID":str(g.RELEASE_ID)}
        return module,env
    def test_preflight_trusted_manual_main_only(self):
        m,env=self.preflight_module()
        for key in ("GITHUB_ACTIONS","GITHUB_EVENT_NAME","GITHUB_REPOSITORY","GITHUB_REF","GITHUB_WORKFLOW_REF",
                    "PEPOUZ_FILTER_STATE_KEY","PEPOUZ_STATE_RELEASE_ID"):
            with patch.object(m,"ReadOnlyGitHub") as client:
                with self.assertRaises(ValueError):m.check(dict(env,**{key:"invalid"}))
                client.assert_not_called()
    def test_preflight_empty_only_and_no_writes(self):
        m,env=self.preflight_module();c=Fake()
        with patch.object(m,"ReadOnlyGitHub",return_value=c),patch.object(c,"upload",side_effect=AssertionError("write")),patch.object(c,"delete",side_effect=AssertionError("delete")):
            m.check(env)
            c.items=[{"name":"unexpected"}]
            with self.assertRaises(ValueError):m.check(env)
            c.items=[];c.private=False
            with self.assertRaises(ValueError):m.check(env)
        c=Fake();self.advance(c,0,True)
        with patch.object(m,"ReadOnlyGitHub",return_value=c),patch.object(c,"download",side_effect=AssertionError("read existing ciphertext")):
            with self.assertRaises(ValueError):m.check(env)
        c=Fake()
        with patch.object(m,"ReadOnlyGitHub",return_value=c),patch.object(c,"assets",side_effect=[[],[{"name":"new"}]]):
            with self.assertRaises(ValueError):m.check(env)
    def test_preflight_readonly_transport(self):
        m,env=self.preflight_module();c=m.ReadOnlyGitHub(env["PEPOUZ_STATE_TOKEN"],g.RELEASE_ID)
        with patch.object(g.GitHub,"request",return_value=b"{}") as request:
            self.assertEqual(c.request("GET",g.API),b"{}")
            for method in ("POST","DELETE","PATCH","PUT"):
                with self.assertRaises(ValueError):c.request(method,g.API)
            self.assertEqual(request.call_count,1)
    def test_preflight_redacts_error_and_success(self):
        import contextlib,io
        m,env=self.preflight_module();out=io.StringIO();err=io.StringIO()
        with patch.dict(m.os.environ,env,clear=True),patch.object(m,"ReadOnlyGitHub",return_value=Fake()),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            self.assertEqual(m.main(),0)
        self.assertIn("EMPTY_READ_ONLY",out.getvalue())
        with patch.dict(m.os.environ,env,clear=True),patch.object(m,"ReadOnlyGitHub",side_effect=ValueError(env["PEPOUZ_STATE_TOKEN"])),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            self.assertEqual(m.main(),2)
        for key in ("PEPOUZ_STATE_TOKEN","PEPOUZ_FILTER_STATE_KEY"):
            self.assertNotIn(env[key],out.getvalue()+err.getvalue())

    def test_preflight_safe_diagnostic_codes(self):
        m,env=self.preflight_module()
        for field,value,code in (
            ("GITHUB_WORKFLOW_REF","unexpected","CONTEXT_WORKFLOW"),
            ("PEPOUZ_FILTER_STATE_KEY","","KEY_MISSING"),
            ("PEPOUZ_FILTER_STATE_KEY","not-a-key","KEY_FORMAT"),
            ("PEPOUZ_STATE_RELEASE_ID","42","RELEASE_ID"),
            ("PEPOUZ_STATE_TOKEN","","TOKEN_MISSING"),
            ("PEPOUZ_STATE_TOKEN","not-a-token","TOKEN_FORMAT")):
            with self.assertRaisesRegex(m.Refused,"^"+code+"$"):
                m.check(dict(env,**{field:value}))
        for attr,code in (("private","REPOSITORY_IDENTITY"),("draft","DRAFT_IDENTITY")):
            c=Fake();setattr(c,attr,False)
            with patch.object(m,"ReadOnlyGitHub",return_value=c):
                with self.assertRaisesRegex(m.Refused,"^"+code+"$"):m.check(env)
        for method,code in (("repo","REPOSITORY_READ"),("release","DRAFT_READ"),("assets","ASSETS_READ")):
            c=m.ReadOnlyGitHub(env["PEPOUZ_STATE_TOKEN"],g.RELEASE_ID)
            with patch.object(g.GitHub,method,side_effect=ValueError(env["PEPOUZ_STATE_TOKEN"])):
                with self.assertRaisesRegex(m.Refused,"^"+code+"$"):getattr(c,method)()
        self.assertEqual(str(m.Refused(env["PEPOUZ_STATE_TOKEN"])),"UNEXPECTED")

    def test_preflight_sanitized_http_and_network_classes(self):
        import io,urllib.error
        m,env=self.preflight_module()
        c=m.ReadOnlyGitHub(env["PEPOUZ_STATE_TOKEN"],g.RELEASE_ID)
        for status in (401,403,404,429,500):
            code=str(status) if status in g.HttpRefused.CODES else "OTHER"
            body=io.BytesIO(b"private server response")
            error=urllib.error.HTTPError(g.API,status,"private server message",{},body)
            with patch.object(c.opener,"open",side_effect=error):
                with self.assertRaisesRegex(m.Refused,"^REPOSITORY_HTTP_"+code+"$"):c.repo()
            self.assertTrue(body.closed)
        with patch.object(c.opener,"open",side_effect=urllib.error.URLError("private network error")):
            with self.assertRaisesRegex(m.Refused,"^REPOSITORY_NETWORK$"):c.repo()
        self.assertEqual(g.HttpRefused(200).status,0)

    def test_population_roundtrip(self):
        # Scale qualification with non-routable synthetic names (no DNS).
        n=10000
        db=sqlite3.connect(":memory:",isolation_level=None);self.addCleanup(db.close)
        db.executescript(life.DDL)
        corpus=[dict(rows()[0],domain=f"state-{i}.example.org") for i in range(n)]
        life.update(db,corpus,sources(),at(0),complete=True)
        sealed,_=s.pack(db,KEY)
        restored,h=s.restore(sealed,KEY,minimum_slot=slot(0),maximum_slot=slot(0));self.addCleanup(restored.close)
        self.assertEqual(h["rows"],n)
        self.assertEqual(restored.execute("SELECT * FROM candidates ORDER BY domain").fetchall(),db.execute("SELECT * FROM candidates ORDER BY domain").fetchall())

if __name__=="__main__":unittest.main(verbosity=2)
