"""The private publication state against a repository that answers wrongly, one detail at a time."""
import base64
import json
import pathlib
import sqlite3
import sys
import unittest
import urllib.error
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_pages_checkpoint as checkpoint
import ads_pages_worker as worker
import ads_remote_state as remote
import sequence_journal
import test_ads_pages_worker as fixture
import trust_policy as trust

NOW,DAY=fixture.NOW,fixture.DAY
OLD,TREE,NEW,NEWTREE="1"*40,"2"*40,"3"*40,"4"*40


class Repository:
    """Just enough of the Git API. `lie` rewrites one answer; `moves` changes the branch after that many reads."""
    def __init__(self,raw,lie=None,moves=None):
        self.raw,self.lie,self.moves=raw,lie or {},moves;self.head,self.heads,self.tags,self.writes=OLD,0,{},[];self.next=None
    def answer(self,name,value):return self.lie[name](value) if name in self.lie else value
    def __call__(self,method,path,body=None):
        blob=remote.blob_id(self.raw)
        if method!="GET":self.writes.append((method,path))
        if path=="":return self.answer("repo",dict(id=remote.private.REPO_ID,full_name=remote.private.REPO,private=True,visibility="private",fork=False,has_pages=False,archived=False,disabled=False))
        if path=="/git/ref/heads/"+remote.BRANCH:
            self.heads+=1
            if self.moves is not None and self.heads>self.moves:return {"ref":"refs/heads/"+remote.BRANCH,"object":{"type":"commit","sha":"9"*40}}
            return self.answer("head",{"ref":"refs/heads/"+remote.BRANCH,"object":{"type":"commit","sha":self.head}})
        if method=="POST" and path=="/git/blobs":
            self.next=base64.b64decode(body["content"]);return self.answer("new blob",{"sha":remote.blob_id(self.next)})
        if method=="POST" and path=="/git/trees":return self.answer("new tree",{"sha":NEWTREE})
        if method=="POST" and path=="/git/commits":return self.answer("new commit",{"sha":NEW,"tree":{"sha":NEWTREE},"parents":[{"sha":p} for p in body["parents"]]})
        if method=="PATCH":
            assert body["force"] is False
            self.head,self.raw=NEW,self.answer("stored",self.next);return {}
        if method=="POST" and path=="/git/refs":
            if self.answer("refuse",None):raise urllib.error.HTTPError("",self.answer("refuse",None),"",{},None)
            if body["ref"] in self.tags:raise urllib.error.HTTPError("",422,"",{},None)
            self.tags[body["ref"]]=body["sha"];return self.answer("witness",{"ref":body["ref"],"object":{"type":"commit","sha":body["sha"]}})
        if path.startswith("/git/ref/tags/"):
            ref="refs/tags/"+path.rsplit("/",1)[1];return self.answer("witness read",{"ref":ref,"object":{"type":"commit","sha":self.tags[ref]}})
        if path.startswith("/git/commits/"):
            sha=path.rsplit("/",1)[1];return self.answer("commit",{"sha":sha,"tree":{"sha":NEWTREE if sha==NEW else TREE}})
        if path.startswith("/git/trees/"):return self.answer("tree",{"sha":path.rsplit("/",1)[1],"truncated":False,"tree":[{"path":remote.NAME,"type":"blob","mode":"100644","sha":blob}]})
        if path=="/git/blobs/"+blob:return self.answer("blob",{"sha":blob,"encoding":"base64","size":len(self.raw),"content":base64.b64encode(self.raw).decode()})
        raise AssertionError((method,path))


def change(**kw):return lambda v:dict(v,**kw)
def entry(**kw):return lambda v:dict(v,tree=[dict(v["tree"][0],**kw)])


class StoreRefusals(unittest.TestCase):
    RAW=b"state one"
    def store(self,lie=None,moves=None):
        self.repo=Repository(self.RAW,lie,moves);return remote.GitState(request=self.repo)

    def test_reading(self):
        self.assertEqual(self.store().load(),(OLD,self.RAW))
        two=lambda v:dict(v,tree=v["tree"]*2)
        for name,lie in (("head",change(ref="refs/heads/main")),("head",change(object={"type":"tag","sha":OLD})),("head",change(object={"type":"commit","sha":"x"})),
                         ("head",change(object={"type":"commit","sha":None})),("commit",change(sha=NEW)),("commit",change(tree={"sha":"A"*40})),
                         ("tree",change(sha=NEWTREE)),("tree",change(truncated=True)),("tree",change(truncated=None)),("tree",change(tree=None)),("tree",change(tree=[])),("tree",two),
                         ("tree",entry(path="other")),("tree",entry(type="tree")),("tree",entry(mode="120000")),("tree",entry(mode="100755")),
                         ("blob",change(encoding="utf-8")),("blob",change(sha="5"*40)),("blob",change(size=3)),("blob",change(content=base64.b64encode(b"state two").decode())),
                         ("blob",change(content="")),("repo",change(private=False))):
            with self.subTest(name=name,lie=str(lie(self.probe(name)))[:70]),self.assertRaises((ValueError,TypeError,KeyError)):self.store({name:lie}).load()
        with self.assertRaises(ValueError):self.store(moves=1).load()  # someone else wrote during the reading

    def probe(self,name):
        r=Repository(self.RAW)
        return {"head":r("GET","/git/ref/heads/"+remote.BRANCH),"commit":r("GET","/git/commits/"+OLD),"tree":r("GET","/git/trees/"+TREE),
                "blob":r("GET","/git/blobs/"+remote.blob_id(self.RAW)),"repo":r("GET","")}[name]

    def test_writing(self):
        store=self.store();self.assertEqual(store.save(OLD,b"state two"),NEW);self.assertEqual(store.load(),(NEW,b"state two"))
        for raw in ("state two",b"",b"x"*(remote.LIMIT+1),None):
            store=self.store()
            with self.assertRaises(ValueError):store.save(OLD,raw)
            self.assertEqual(self.repo.writes,[])
        for expected in (NEW,"x",None):
            store=self.store()
            with self.assertRaises(ValueError):store.save(expected,b"state two")
            self.assertEqual(self.repo.writes,[])
        for name,lie in (("new blob",change(sha="5"*40)),("new tree",change(sha="x")),("new commit",change(parents=[])),("new commit",change(parents=[{"sha":NEW}])),
                         ("new commit",change(tree={"sha":TREE})),("new commit",change(sha=5))):
            store=self.store({name:lie})
            with self.subTest(name=name),self.assertRaises(ValueError):store.save(OLD,b"state two")
            self.assertNotIn("PATCH",[m for m,_ in self.repo.writes])  # the branch never moved
        store=self.store({"stored":lambda _:b"state three"})
        with self.assertRaises(ValueError):store.save(OLD,b"state two")

    def test_a_deployment_witness_is_unique_and_exact(self):
        store=self.store();store.claim_attempt(OLD,4);self.assertEqual(self.repo.tags,{"refs/tags/pepouz-ads-attempt-v1-4":OLD})
        store.claim_attempt(OLD,4,"-r2")
        for args in ((OLD,0),(OLD,"4"),(OLD,True),(OLD,4,"-r9"),(OLD,4,None),("x",4),(NEW,5)):
            store=self.store()
            with self.subTest(args=args),self.assertRaises(ValueError):store.claim_attempt(*args)
            self.assertEqual(self.repo.writes,[])
        for name in ("witness","witness read"):
            for lie in (change(ref="refs/tags/other"),change(object={"type":"tag","sha":OLD}),change(object={"type":"commit","sha":NEW}),change(object={})):
                with self.subTest(name=name),self.assertRaises(ValueError):self.store({name:lie}).claim_attempt(OLD,4)
        with self.assertRaises(ValueError):self.store(moves=1).claim_attempt(OLD,4)  # state moved after the witness
        for claim in ("claim_succession","claim_retry"):
            for code in (401,403,404,409,500,503):
                with self.subTest(claim=claim,code=code),self.assertRaises(urllib.error.HTTPError) as seen:
                    getattr(self.store({"refuse":lambda _:code}),claim)(OLD,4)
                self.assertEqual((seen.exception.code,len(self.repo.writes)),(code,1))  # an unknown refusal is never tried again


class SnapshotRefusals(fixture.WorkerTest):
    def setUp(self):
        super().setUp();self.pin=worker.record_identity(self.record);self.cp,self.journal=self.empty(),self.empty()
        checkpoint.initialize(self.cp,self.record,self.pin)
        self.journal.execute("BEGIN IMMEDIATE");sequence_journal.prepare(self.journal);self.journal.commit()
    def empty(self):
        db=sqlite3.connect(":memory:",isolation_level=None);self.addCleanup(db.close);return db
    def snap(self,seed=None):return remote.snapshot(self.cp,self.journal,self.pages,self.record if seed is None else seed)
    def restore(self,raw,seed=None):return remote.restore(raw,self.empty(),self.empty(),self.dir/"out.zip",self.record if seed is None else seed)
    def prepare(self):
        return checkpoint.stage(self.cp,self.pin,self.inputs,self.journal,self.private,self.pages,self.key,clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))

    def test_a_snapshot_is_whole_bound_and_canonical(self):
        raw=self.snap();self.restore(raw);value=json.loads(raw)
        def forged(**kw):return trust.canonical(dict(value,**kw))
        broken=bytearray(remote.decode(value["checkpoint"],remote.DB_LIMIT));broken[100:108]=b"\xff"*8
        for bad in (b"",raw.decode(),b" "*(remote.LIMIT+1),raw+b" ",json.dumps(value).encode(),b"[]",forged(schema="other"),forged(seed_sha256="1"*64),forged(extra=1),
                    trust.canonical({k:v for k,v in value.items() if k!="pages"}),forged(pages=remote.encode(b"zip")),forged(checkpoint=value["journal"]),forged(journal=value["checkpoint"]),
                    forged(checkpoint=remote.encode(bytes(broken)))):
            with self.subTest(size=len(bad)),self.assertRaises((ValueError,TypeError,sqlite3.Error)):self.restore(bad)
        higher=dict(self.record,accepted_sequence=3);other=dict(self.record,root_sha256="1"*64)
        for seed in (higher,other,dict(self.record,snapshot_sha256=dict(self.record["snapshot_sha256"],**{"_headers":"1"*64}))):
            with self.assertRaises(ValueError):self.restore(raw,seed)
            with self.assertRaises(ValueError):self.snap(seed)

    def test_state_and_signing_journal_must_agree(self):
        self.journal.execute("BEGIN")
        with self.assertRaises(ValueError):self.snap()
        self.journal.rollback()
        for family,sequence in (("advertising",3),("security",1)):  # a number used without its preparation, or by the other family
            self.journal.execute("BEGIN IMMEDIATE");sequence_journal.advance(self.journal,family,sequence);self.journal.commit()
            with self.subTest(family=family),self.assertRaises(ValueError):self.snap()
            self.journal.execute("DELETE FROM rehearsal_sequences")
        self.snap();self.prepare();raw=self.snap();value=json.loads(raw)
        self.assertIsNotNone(value["pages"]);self.restore(raw);(self.dir/"out.zip").unlink()
        with self.assertRaises((ValueError,TypeError)):self.restore(trust.canonical(dict(value,pages=None)))
        self.journal.execute("BEGIN IMMEDIATE");self.journal.execute("DELETE FROM unchanged_renewal");self.journal.execute("UPDATE rehearsal_sequences SET sequence=4");self.journal.commit()
        with self.assertRaises(ValueError):self.snap()

    def test_first_installation_only_on_an_empty_branch_and_without_consent(self):
        seen=[]
        def store(lie=None,tree=remote.EMPTY_TREE):
            repo=Repository(b"x",dict({"commit":lambda v:dict(v,tree={"sha":tree})} if not lie else lie));s=remote.GitState(request=repo);seen.append(repo);return s
        def start(s,head=OLD,**kw):
            return remote.cycle(s,self.record,self.inputs,self.key,None,clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n),initialize_head=head,**kw)
        for s,head,kw in ((store(),NEW,{}),(store(),"x",{}),(store(),OLD,dict(consent=True)),(store(),OLD,dict(consent=1)),(store(tree=TREE),OLD,{}),
                          (store({"commit":lambda v:dict(v,sha=NEW,tree={"sha":remote.EMPTY_TREE})}),OLD,{})):
            with self.assertRaises(ValueError):start(s,head,**kw)
        self.assertEqual([r.writes for r in seen],[[]]*len(seen))
        for consent in (1,None,"yes"):
            with self.assertRaises(ValueError):remote.cycle(store(),self.record,self.inputs,self.key,None,clock_ms=lambda:NOW,consent=consent)

    def test_the_independent_record_is_exact(self):
        good=self.record;hashes=[k for k in good if k.endswith("sha256") and k!="snapshot_sha256"]
        self.assertEqual(len(hashes),5)
        for bad in [None,[good],dict(good,extra=1),{k:v for k,v in good.items() if k!="schema"},dict(good,schema="x"),dict(good,policy_epoch=0),dict(good,policy_epoch="1"),
                    dict(good,accepted_sequence=0),dict(good,accepted_sequence=True),dict(good,snapshot_sha256={})]+[dict(good,**{k:"x"}) for k in hashes]:
            with self.subTest(bad=str(bad)[:40]),self.assertRaises((ValueError,TypeError)):worker.record_identity(bad)
        for name in ("root_pin","checkpoint","authorization_pin","scope_sha256","psl_hash"):
            changed=dict(self.inputs,**{name:(9,"1"*64) if name=="checkpoint" else "1"*64})
            with self.subTest(name=name),self.assertRaises(ValueError):worker.inspect(good,changed,clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))
        for now in (None,"1",True):
            with self.assertRaises(ValueError):worker.inspect(good,self.inputs,clock_ms=lambda:now,fetcher=lambda n,l:self.public.get(n))


for _name in [n for n in dir(fixture.WorkerTest) if n.startswith("test_")]:setattr(SnapshotRefusals,_name,None)

if __name__=="__main__":unittest.main()
