import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("recipe",Path(__file__).with_name("run-j3-physical-recipe.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class RecipeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.a=SimpleNamespace(apk=root/"apk",probe_apk=root/"probe",psl=root/"psl",output=root/"reports",samples=1,interval=1)
        for n in ("apk","probe_apk","psl"):
            path=getattr(self.a,n)
            path.write_bytes(n.encode())
            setattr(self.a,("probe" if n=="probe_apk" else n)+"_sha256",m.sha(path))
        self.calls=[]
        self.install_args=[]
        self.setup_identity="a"*64
        self.valid_latency=True
        self.probe_identity=self.a.probe_sha256
        self.corpus_identity="a"*64
        def run(script,*args):
            self.calls.append(script)
            if script.startswith("install"):self.install_args=list(args)
            path=Path(args[args.index("--output")+1])
            report={"status":"INSTALLED_NOT_QUALIFIED","apk_sha256":self.a.apk_sha256,"candidate_sha256":self.setup_identity} if script.startswith("install") else (
                {"status":"FIXED_PROBES_PASS","apk_sha256":self.a.apk_sha256,"probe_sha256":self.probe_identity,"candidate_sha256":self.corpus_identity,"passed":24,"expected":24,"latency_us":{"test":1} if self.valid_latency else None} if script.startswith("run-j3") else
                {"status":"OBSERVATIONS_ONLY","apk_sha256":self.a.apk_sha256})
            if "--phase" in args:
                report.update(operator_declared_phase=args[args.index("--phase")+1],phase_independently_verified=False)
            path.write_text(json.dumps(report))
        self.addCleanup(patch.stopall)
        patch.object(m.shutil,"which",return_value="/tool").start()
        patch.object(m,"run",side_effect=run).start()
    def test_complete(self):
        r=m.recipe(self.a,lambda _: "READY")
        self.assertEqual(r["status"],"FIXED_PROBES_AND_OBSERVATIONS_COMPLETE")
        self.assertFalse(r["operational_approval"])
        self.assertEqual(len(r["reports_sha256"]),3)
    def test_resource_phases(self):
        self.a.resource_phases=True
        r=m.recipe(self.a,lambda _: "READY")
        self.assertTrue(r["resource_phases_collected"])
        self.assertEqual(len(r["reports_sha256"]),6)
        self.assertFalse(r["operational_approval"])
    def test_resource_phase_refusal(self):
        self.a.resource_phases=True
        answers=iter(["READY","READY","NO"])
        r=m.recipe(self.a,lambda _:next(answers))
        self.assertEqual(r["status"],"INCOMPLETE")
        self.assertEqual(len(r["reports_sha256"]),4)
    def test_no_consent_to_probes(self):
        r=m.recipe(self.a,lambda _: "NO")
        self.assertEqual(r["status"],"INCOMPLETE")
        self.assertEqual(len(self.calls),1)
    def test_wrong_digest(self):
        self.a.apk_sha256="0"*64
        with self.assertRaises(ValueError):m.recipe(self.a)
        self.assertFalse(self.calls)
        self.assertFalse(self.a.output.exists())
    def test_wrong_probe_identity(self):
        self.probe_identity="b"*64
        with self.assertRaises(ValueError):m.recipe(self.a,lambda _: "READY")
        self.assertEqual(json.loads((self.a.output/"recipe-index.json").read_text())["status"],"INCOMPLETE")
    def test_wrong_corpus_identity(self):
        self.corpus_identity="b"*64
        with self.assertRaises(ValueError):m.recipe(self.a,lambda _: "READY")
        self.assertEqual(json.loads((self.a.output/"recipe-index.json").read_text())["status"],"INCOMPLETE")
    def local_candidate(self):
        self.a.candidate=self.a.output.parent/"candidate"
        self.a.candidate.mkdir()
        (self.a.candidate/"candidate.txt").write_bytes(b"fixture")
        (self.a.candidate/"ATTRIBUTION.txt").write_bytes(b"notice")
        self.a.body_sha256=m.sha(self.a.candidate/"candidate.txt")
        self.a.attribution_sha256=m.sha(self.a.candidate/"ATTRIBUTION.txt")
        self.a.rights_reviewed=True
        self.setup_identity=self.corpus_identity=self.a.body_sha256
    def test_local_candidate(self):
        self.local_candidate()
        r=m.recipe(self.a,lambda _: "READY")
        self.assertEqual(r["candidate_sha256"],self.a.body_sha256)
        self.assertEqual(self.install_args[self.install_args.index("--candidate")+1],self.a.candidate)
        self.assertEqual(self.install_args[self.install_args.index("--body-sha256")+1],self.a.body_sha256)
        self.assertEqual(self.install_args[self.install_args.index("--attribution-sha256")+1],self.a.attribution_sha256)
        self.assertIn("--rights-reviewed",self.install_args)
    def test_local_tamper(self):
        self.local_candidate()
        (self.a.candidate/"ATTRIBUTION.txt").write_bytes(b"changed")
        with self.assertRaises(ValueError):m.recipe(self.a)
        self.assertFalse(self.calls)
        self.assertFalse(self.a.output.exists())
    def test_local_no_rights(self):
        self.local_candidate()
        self.a.rights_reviewed=False
        with self.assertRaises(ValueError):m.recipe(self.a)
        self.assertFalse(self.calls)
    def test_local_wrong_final_corpus(self):
        self.local_candidate()
        self.setup_identity=self.corpus_identity="b"*64
        with self.assertRaises(ValueError):m.recipe(self.a,lambda _: "READY")
        self.assertEqual(json.loads((self.a.output/"recipe-index.json").read_text())["status"],"INCOMPLETE")
    def test_missing_latency(self):
        self.valid_latency=False
        with self.assertRaises(ValueError):m.recipe(self.a,lambda _: "READY")
        self.assertEqual(json.loads((self.a.output/"recipe-index.json").read_text())["status"],"INCOMPLETE")
if __name__=="__main__":unittest.main(verbosity=2)
