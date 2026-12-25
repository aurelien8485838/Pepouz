"""Guards of the automatic publication that deliberate errors had crossed unseen. No key, no network."""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_pages_checkpoint as checkpoint
import ads_pages_worker as worker
import ads_remote_state as remote
import heuristic_state_github as private
import trust_policy as trust

class Guards(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory();self.addCleanup(self.dir.cleanup);self.d=pathlib.Path(self.dir.name)

    def test_the_state_is_written_only_to_the_private_store(self):
        good={"id":private.REPO_ID,"full_name":private.REPO,"private":True,"visibility":"private","fork":False,"has_pages":False,"archived":False,"disabled":False}
        remote.GitState(request=lambda *a:dict(good)).target()
        for key,bad in (("id",private.REPO_ID+1),("full_name","aurelien8485838/Pepouz"),("private",False),("private",None),("visibility","public"),("visibility","internal"),
                        ("fork",True),("has_pages",True),("archived",True),("disabled",True),("fork",None)):
            with self.subTest(key=key,bad=bad),self.assertRaises(ValueError):remote.GitState(request=lambda *a:dict(good,**{key:bad})).target()

    def test_only_a_dedicated_token_is_accepted(self):
        remote.GitState("github_pat_"+"a"*40)
        for token in (None,"","ghp_"+"a"*40,"github_pat_short","github_pat_"+"a"*40+"\n",b"github_pat_"+b"a"*40):
            with self.subTest(token=token),self.assertRaises(ValueError):remote.GitState(token)

    def test_encoded_state_has_one_writing_and_a_size(self):
        self.assertEqual(remote.decode(remote.encode(b"abcd"),4),b"abcd")
        for value,limit in ((remote.encode(b"abcde"),4),("",4),("YWJj\n",4),("YWJjZB==",4),(None,4)):
            with self.subTest(value=value),self.assertRaises(ValueError):remote.decode(value,limit)

    def test_inputs_are_regular_files_of_a_known_size(self):
        f=self.d/"a";f.write_bytes(b"1234");self.assertEqual(worker.bounded(f,4),b"1234")
        with self.assertRaises(ValueError):worker.bounded(f,3)
        link=self.d/"l";link.symlink_to(f)
        empty=self.d/"e";empty.write_bytes(b"")
        for p in (link,self.d,self.d/"absent",empty):
            with self.subTest(p=p.name),self.assertRaises(ValueError):worker.bounded(p,4)

    def test_a_checkpoint_must_be_canonical_and_bound_to_its_pin(self):
        raw=trust.canonical({"a":1});self.assertEqual(checkpoint._decode(raw,"p",lambda v:"p"),{"a":1})
        for data,validator in ((raw,lambda v:"q"),(b'{"a": 1}',lambda v:"p"),(b"",lambda v:"p"),(raw.decode(),lambda v:"p")):
            with self.subTest(data=data),self.assertRaises(ValueError):checkpoint._decode(data,"p",validator)
        big=trust.canonical({"a":"b"*worker.RECEIPT_LIMIT})
        with self.assertRaises(ValueError):checkpoint._decode(big,"p",lambda v:"p")

    def status(self,left,seq=3,maximum=9,scope_left=60*86400000):
        """The decision taken every six hours, with the real windows."""
        now=1_800_000_000_000;expiry=now+left
        record={"root_sha256":"r","policy_epoch":1,"policy_sha256":"p","authorization_sha256":"a","scope_sha256":"s","psl_sha256":"l","snapshot_sha256":{},"accepted_sequence":seq}
        inputs={"root_pin":"r","checkpoint":(1,"p"),"authorization_pin":"a","scope_sha256":"s","psl_hash":"l","scope_signature":b""}
        inputs.update({k:None for k in worker.SCOPE_FIELDS if k not in inputs})
        with mock.patch.object(worker,"record_identity",return_value="i"),mock.patch.object(worker.scoped,"verify_public_scope",return_value=(mock.MagicMock(),{"maximum_sequence":maximum,"expires_ms":now+scope_left})), \
             mock.patch.object(worker.scoped,"mandate_wire",return_value=b""),mock.patch.object(worker.layout,"observe",return_value={}),mock.patch.object(worker,"_verify_hosted",return_value=(seq,expiry)):
            ok=worker.inspect(record,inputs,clock_ms=lambda:now)[1]["status"]
            for key in ("root_pin","authorization_pin","scope_sha256","psl_hash"):
                with self.assertRaises(ValueError):worker.inspect(record,dict(inputs,**{key:"x"}),clock_ms=lambda:now)
            with self.assertRaises(ValueError):worker.inspect(record,dict(inputs,checkpoint=(2,"p")),clock_ms=lambda:now)
        return ok

    def test_when_a_list_is_renewed(self):
        window=worker.renewal.WINDOW["advertising"]
        self.assertEqual(self.status(window+1),"NOT_DUE")
        self.assertEqual(self.status(window),"READY_PRIVATE")
        self.assertEqual(self.status(1),"READY_PRIVATE")
        self.assertEqual(self.status(window,seq=8),"READY_PRIVATE")
        self.assertEqual(self.status(window,seq=9),"MANDATE_EXHAUSTED")
        self.assertEqual(self.status(window,scope_left=window),"MANDATE_EXHAUSTED")
        with self.assertRaises(ValueError):self.status(0)

    @unittest.skipIf(os.name=="nt","POSIX permissions")
    def test_signing_refuses_a_journal_others_can_read(self):
        """The command line itself, up to the signing step."""
        files={k:self.d/k for k in ("journal","private.zip","pages.zip","key")}
        def run(*extra,mode=0o600,link=False):
            j=files["journal"]
            if j.is_symlink() or j.exists():j.unlink()
            if link:(self.d/"real").write_bytes(b"");(self.d/"real").chmod(0o600);j.symlink_to(self.d/"real")
            else:j.write_bytes(b"");j.chmod(mode)
            base=["--review-dir",str(self.d),"--record",str(self.d/"r"),"--record-sha256","0"*64,"--allow-network"]
            with mock.patch.object(worker,"load_request",return_value=({}, {})),mock.patch.object(worker,"stage",return_value={"staged":1}) as stage, \
                 mock.patch.object(worker,"inspect",return_value=({}, {"seen":1})),contextlib.redirect_stdout(io.StringIO()):
                return worker.main(base+list(extra)),stage.call_count
        sign=["--stage-private","--journal",str(files["journal"]),"--private-package",str(files["private.zip"]),"--pages-package",str(files["pages.zip"]),"--delegated-key",str(files["key"])]
        self.assertEqual(run(*sign),(0,1))
        for mode in (0o640,0o604,0o644,0o666):self.assertEqual(run(*sign,mode=mode),(1,0))
        self.assertEqual(run(*sign,link=True),(1,0))
        self.assertEqual(run(*sign,"--receipt-sha256","0"*64),(1,0))
        self.assertEqual(run(*sign[:-2]),(1,0))
        self.assertEqual(run(*(sign[:-1]+[str(files["journal"])])),(1,0))
        self.assertEqual(run(),(0,0))
        self.assertEqual(run("--journal",str(files["journal"])),(1,0));self.assertEqual(run("--receipt-sha256","0"*64),(1,0))
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):worker.main(["--review-dir",".","--record","r","--record-sha256","0"])

if __name__=="__main__":unittest.main()
