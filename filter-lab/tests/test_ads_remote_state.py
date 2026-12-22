import hashlib
import pathlib
import sys
import unittest
import zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_remote_state as remote
import ads_pages_publish as publisher
import ads_pages_layout as layout
import test_ads_pages_worker as fixture
import trust_policy as trust

class FakeStore:
    """Independent runs, with CAS and fixture-only Git storage."""
    def __init__(self):
        self.h="a"*40;self.tree=remote.EMPTY_TREE;self.raw=None;self.fail=False;self.writes=0;self.tags={}
    def target(self): pass
    def head(self): return self.h
    def request(self,method,path):
        if path.startswith("/git/commits/"):return {"sha":self.h,"tree":{"sha":self.tree}}
        raise AssertionError("empty tree endpoint must not be called")
    def load(self): return self.h,self.raw
    def claim_attempt(self,head,sequence):
        if head!=self.h or sequence in self.tags:raise ValueError("attempt witness exists")
        self.tags[sequence]=head
    def claim_retry(self,head,sequence):
        for name in (str(sequence)+"-r2",str(sequence)+"-r3"):
            if name not in self.tags:self.tags[name]=head;return
        raise ValueError("exhausted")
    def claim_succession(self,head,sequence):
        if sequence in self.tags:return self.claim_retry(head,sequence)
        self.claim_attempt(head,sequence)
    def save(self,head,raw):
        if head!=self.h or self.fail:raise ValueError("CAS conflict")
        self.raw=raw;self.writes+=1;self.h=hashlib.sha1(raw,usedforsecurity=False).hexdigest()
        return self.h

class RemoteTest(fixture.WorkerTest):
    def setUp(self):
        super().setUp()
        self.store=FakeStore();self.live=dict(self.public);self.tokens=[];self.posts=[]
    def run_cycle(self,**kwargs):
        def token():self.tokens.append(True);return "fixture"
        def api(path,token,body=None,content_type=None):
            t=publisher.transport
            if path==t.PROJECT:return dict(name="pepouze-filters",subdomain="pepouze-filters.pages.dev",production_branch="main")
            if path==t.PROJECT+"/upload-token":return {"jwt":"fixture-scoped-upload-token"}
            if path=="/pages/assets/check-missing":return []
            if path=="/pages/assets/upsert-hashes":return None
            if path==t.PROJECT+"/deployments":
                self.posts.append(path)
                raise RuntimeError("ambiguous response")
            self.fail("unexpected route")
        return remote.cycle(self.store,self.record,self.inputs,self.key,token,clock_ms=lambda:fixture.NOW,
            fetcher=lambda n,l:self.live.get(n),transport_options=dict(call=api,key=lambda b:hashlib.sha256(b).hexdigest()[:32],sleep=lambda _:None),**kwargs)
    def initialize(self):
        self.assertEqual(self.run_cycle(initialize_head=self.store.h)["status"],"REMOTE_INITIALIZED")
    def test_nonempty_bootstrap_refused(self):
        self.store.tree="b"*40
        with self.assertRaises(ValueError):self.initialize()
        self.assertEqual(self.store.writes,0)
        self.assertEqual(self.calls,[])
    def test_empty_tree_identity(self):
        self.assertEqual(remote.EMPTY_TREE,hashlib.sha1(b"tree 0\x00",usedforsecurity=False).hexdigest())
        self.initialize()
        self.assertEqual(self.store.writes,1)
        self.assertEqual(self.calls,[])
    def test_restart_and_ambiguous_post(self):
        self.initialize()
        self.assertEqual(self.run_cycle()["status"],"STAGED_PRIVATE")
        saved=self.store.raw
        self.assertEqual(self.run_cycle()["status"],"QUALIFICATION_ONLY")
        self.assertEqual(saved,self.store.raw)
        with self.assertRaises(RuntimeError):self.run_cycle(consent=True)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(len(self.tokens),1)
        # The exact predecessor is still live: two more witnessed POSTs, then stop.
        for count in (2,3):
            with self.assertRaises(RuntimeError):self.run_cycle(consent=True)
            self.assertEqual(len(self.posts),count)
        with self.assertRaises(ValueError):self.run_cycle(consent=True)
        self.assertEqual((len(self.posts),len(self.tokens)),(3,3))
        # Reconstruct the exact target from remote pending snapshot.
        import json,base64,io
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(json.loads(self.store.raw)["pages"]))) as z:
            self.live={n:z.read(n) for n in layout.LIMITS}
        self.assertTrue(self.run_cycle(consent=True)["checkpoint_advanced"])
        self.assertEqual(len(self.posts),3)
        self.assertEqual(self.calls,["advertising"])
    def test_branch_restore_cannot_repeat_post(self):
        self.initialize();self.run_cycle()
        old_head,old_raw=self.store.load()
        with self.assertRaises(RuntimeError):self.run_cycle(consent=True)
        self.store.h,self.store.raw=old_head,old_raw
        with self.assertRaises(ValueError):self.run_cycle(consent=True)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(len(self.tokens),1)

    def test_cas_failure_prevents_token_and_post(self):
        self.initialize();self.run_cycle()
        self.store.fail=True
        with self.assertRaises(ValueError):self.run_cycle(consent=True)
        self.assertEqual(self.tokens,[]);self.assertEqual(self.posts,[])
    def test_wrong_seed_or_missing_snapshot(self):
        with self.assertRaises(ValueError):self.run_cycle()
        self.initialize()
        self.record=dict(self.record,accepted_sequence=1)
        with self.assertRaises(ValueError):self.run_cycle()
        self.assertEqual(self.calls,[])

for name in fixture.WorkerTest.__dict__:
    if name.startswith("test_"):setattr(RemoteTest,name,None)


class GitAdapterTest(unittest.TestCase):
    def test_exact_ref_and_nonforce_write(self):
        import base64
        raw=b"fixture"; old="1"*40; new="2"*40; tree="3"*40
        head=[old]; writes=[]; pin=remote.blob_id(raw)
        def request(method,path,body=None):
            if method=="GET" and path=="":
                return dict(id=remote.private.REPO_ID,full_name=remote.private.REPO,private=True,
                    visibility="private",fork=False,has_pages=False,archived=False,disabled=False)
            if path=="/git/ref/heads/"+remote.BRANCH:
                return {"ref":"refs/heads/"+remote.BRANCH,"object":{"type":"commit","sha":head[0]}}
            if method=="POST":
                writes.append((path,body))
                if path=="/git/blobs":return {"sha":pin}
                if path=="/git/trees":return {"sha":tree}
                if path=="/git/commits":return {"sha":new,"tree":{"sha":tree},"parents":[{"sha":old}]}
            if method=="PATCH":
                writes.append((path,body));head[0]=new;return {}
            if path=="/git/commits/"+new:return {"sha":new,"tree":{"sha":tree}}
            if path=="/git/trees/"+tree:return {"sha":tree,"truncated":False,"tree":[
                {"path":remote.NAME,"type":"blob","mode":"100644","sha":pin}]}
            if path=="/git/blobs/"+pin:return {"sha":pin,"encoding":"base64","size":len(raw),"content":base64.b64encode(raw).decode()}
            self.fail((method,path))
        store=remote.GitState(request=request)
        self.assertEqual(store.save(old,raw),new)
        self.assertEqual(writes[-1],("/git/refs/heads/"+remote.BRANCH,{"sha":new,"force":False}))
        with self.assertRaises(ValueError):store.save(old,raw)
        self.assertEqual(len(writes),4)

    def test_witness_create_only(self):
        head="1"*40; ref="refs/tags/"+remote.ATTEMPT_PREFIX+"3"; created=[]
        def request(method,path,body=None):
            if path=="":
                return dict(id=remote.private.REPO_ID,full_name=remote.private.REPO,private=True,
                    visibility="private",fork=False,has_pages=False,archived=False,disabled=False)
            if path=="/git/ref/heads/"+remote.BRANCH:
                return {"ref":"refs/heads/"+remote.BRANCH,"object":{"type":"commit","sha":head}}
            witness={"ref":ref,"object":{"type":"commit","sha":head}}
            if method=="POST":
                self.assertEqual((path,body),("/git/refs",{"ref":ref,"sha":head}))
                if created:raise ValueError("already exists")
                created.append(True);return witness
            self.assertEqual(path,"/git/ref/tags/"+remote.ATTEMPT_PREFIX+"3")
            return witness
        store=remote.GitState(request=request)
        store.claim_attempt(head,3)
        with self.assertRaises(ValueError):store.claim_attempt(head,3)
        self.assertEqual(len(created),1)

    def test_retry_witnesses_are_bounded(self):
        import urllib.error
        head="1"*40;taken={"4"};other=[None]
        def request(method,path,body=None):
            if path=="":
                return dict(id=remote.private.REPO_ID,full_name=remote.private.REPO,private=True,
                    visibility="private",fork=False,has_pages=False,archived=False,disabled=False)
            if path=="/git/ref/heads/"+remote.BRANCH:
                return {"ref":"refs/heads/"+remote.BRANCH,"object":{"type":"commit","sha":head}}
            name=(body["ref"] if method=="POST" else path).rsplit(remote.ATTEMPT_PREFIX,1)[1]
            if method=="POST":
                if other[0]:raise urllib.error.HTTPError("",other[0],"",{},None)
                if name in taken:raise urllib.error.HTTPError("",422,"",{},None)
                taken.add(name)
            return {"ref":"refs/tags/"+remote.ATTEMPT_PREFIX+name,"object":{"type":"commit","sha":head}}
        store=remote.GitState(request=request)
        store.claim_succession(head,4);store.claim_retry(head,4)
        self.assertEqual(taken,{"4","4-r2","4-r3"})
        with self.assertRaises(ValueError):store.claim_retry(head,4)
        other[0]=503
        with self.assertRaises(urllib.error.HTTPError):store.claim_succession(head,5)

    def test_public_repo_refused_before_any_write(self):
        def request(method,path,body=None):
            self.assertEqual((method,path),("GET",""))
            return {"id":remote.private.REPO_ID,"full_name":remote.private.REPO,"private":False}
        with self.assertRaises(ValueError):remote.GitState(request=request).save("1"*40,b"x")

if __name__=="__main__":unittest.main()
