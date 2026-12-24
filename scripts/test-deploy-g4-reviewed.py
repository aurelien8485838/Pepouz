import hashlib
import json
import importlib.util
import pathlib
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("deploy",pathlib.Path(__file__).with_name("deploy-g4-reviewed.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class DeployTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.attempt=pathlib.Path(tmp.name)/"attempt.json"
        self.files={n:n.encode() for n in set(m.pre.LIMITS)|{"_headers"}}
        self.pins={n:m.pre.digest(b) for n,b in self.files.items()}
        self.pin=m.inventory_id(self.pins)
        self.status="READY_FOR_SEPARATE_REVIEW"
        self.calls=[];self.token_reads=0;self.unknown=False;self.race=False;self.abort=False;self.now=m.pre.host.G3_EXPIRY-1000
    def observe(self):
        return self.files,dict(status=self.status,target_files_sha256=self.pins,
                              observed_files_sha256={"manifest":"g3"},signature_verified=True)
    def supplier(self):
        self.token_reads+=1;return "fixture-account-token"
    def api(self,path,token,body=None,content_type=None):
        self.calls.append(path)
        if path==m.PROJECT:return dict(name="pepouze-filters",subdomain="pepouze-filters.pages.dev",production_branch="main")
        if path==m.PROJECT+"/upload-token":return {"jwt":"fixture-scoped-upload-token"}
        if path=="/pages/assets/check-missing":return []
        if path=="/pages/assets/upsert-hashes":
            if self.race:self.status="unexpected"
            return None
        if path==m.PROJECT+"/deployments":
            self.assertTrue(self.attempt.is_file())
            if not self.abort:self.status="ALREADY_PRESENT"
            if self.unknown:raise RuntimeError("ambiguous response")
            return {"id":"fixture-deployment"}
        self.fail("unexpected API route")
    def run_promotion(self,consent=True,pin=None):
        return m.promotion(self.observe,self.pin if pin is None else pin,consent=consent,
                           token_supplier=self.supplier,attempt=self.attempt,call=self.api,
                           key=lambda b:hashlib.sha256(b).hexdigest()[:32],sleep=lambda n:None,clock_ms=lambda:self.now)
    def test_default_and_already_no_credential_access(self):
        self.assertEqual(self.run_promotion(False)["status"],"QUALIFICATION_ONLY")
        self.status="ALREADY_PRESENT"
        self.assertEqual(self.run_promotion()["status"],"ALREADY_PRESENT")
        self.assertEqual(self.token_reads,0);self.assertEqual(self.calls,[])
    def test_one_post_then_idempotent(self):
        r=self.run_promotion()
        self.assertTrue(r["public_readback_verified"]);self.assertTrue(r["deployment_performed"])
        self.assertEqual(self.calls.count(m.PROJECT+"/deployments"),1)
        self.assertEqual(self.run_promotion()["status"],"ALREADY_PRESENT")
        self.assertEqual(self.calls.count(m.PROJECT+"/deployments"),1)
    def test_ambiguous_post_reconciles_read_only(self):
        self.unknown=True
        r=self.run_promotion()
        self.assertTrue(r["public_readback_verified"])
        self.assertFalse(r["deployment_performed"])
        self.assertEqual(self.calls.count(m.PROJECT+"/deployments"),1)
    def test_uncertain_does_not_retry(self):
        self.unknown=True;self.abort=True
        with self.assertRaises(RuntimeError):self.run_promotion()
        with self.assertRaises(ValueError):self.run_promotion()
        self.assertEqual(self.calls.count(m.PROJECT+"/deployments"),1)
    def test_transient_staging_failures_do_not_burn_the_attempt(self):
        original=self.api;failed=set()
        def flaky(path,token,body=None,content_type=None):
            if path!=m.PROJECT+"/deployments" and path not in failed:
                failed.add(path);raise RuntimeError("temporary outage")
            return original(path,token,body,content_type)
        self.api=flaky
        self.assertTrue(self.run_promotion()["public_readback_verified"])
        self.assertEqual(len(failed),4)
        self.assertEqual(self.calls.count(m.PROJECT+"/deployments"),1)

    def test_persistent_credential_refusal_stops_before_attempt_record(self):
        def refused(path,*args):
            self.calls.append(path);raise RuntimeError("refused")
        self.api=refused
        with self.assertRaises(RuntimeError):self.run_promotion()
        self.assertEqual(self.calls,[m.PROJECT]*3)
        self.assertFalse(self.attempt.exists())

    def test_window_closed_before_credential_access(self):
        for now in (m.pre.host.G3_EXPIRY-7*m.pre.DAY-1,m.pre.host.G3_EXPIRY):
            self.now=now
            with self.assertRaisesRegex(ValueError,"activation window closed"):
                self.run_promotion()
        self.assertEqual(self.token_reads,0)
        self.assertEqual(self.calls,[])
        self.assertFalse(self.attempt.exists())

    def test_expiry_after_attempt_prevents_post(self):
        original=self.observe
        def delayed():
            if self.attempt.exists():
                self.now=m.pre.host.G3_EXPIRY
            return original()
        self.observe=delayed
        with self.assertRaisesRegex(ValueError,"activation window closed"):
            self.run_promotion()
        self.assertTrue(self.attempt.exists())
        self.assertNotIn(m.PROJECT+"/deployments",self.calls)

    def test_host_race_after_attempt_prevents_post(self):
        original=self.observe
        def raced():
            files,receipt=original()
            if self.attempt.exists():receipt["observed_files_sha256"]={"manifest":"changed"}
            return files,receipt
        self.observe=raced
        with self.assertRaisesRegex(ValueError,"host changed before deployment"):
            self.run_promotion()
        self.assertTrue(self.attempt.exists())
        self.assertNotIn(m.PROJECT+"/deployments",self.calls)

    def test_scoped_upload_and_manifest(self):
        calls=[]
        def api(path,token,body=None,content_type=None):
            calls.append((path,token))
            if path=="/pages/assets/check-missing":
                return json.loads(body)["hashes"]
            if path=="/pages/assets/upload":
                assets=json.loads(body)
                self.assertEqual(len(assets),4)
                self.assertTrue(all(x["base64"] is True for x in assets))
                return None
            if path==m.PROJECT+"/deployments":
                self.assertIn(b'name="manifest"',body)
                self.assertIn(b'name="_headers"',body)
                self.assertIn(b'filename="_headers"',body)
            return self.api(path,token,body,content_type)
        result=m.promotion(self.observe,self.pin,consent=True,token_supplier=self.supplier,
            attempt=self.attempt,call=api,key=lambda b:hashlib.sha256(b).hexdigest()[:32],sleep=lambda n:None,clock_ms=lambda:self.now)
        self.assertTrue(result["public_readback_verified"])
        for path,token in calls:
            self.assertEqual(token,"fixture-scoped-upload-token" if path in m.ASSETS else "fixture-account-token")

    def test_race_and_wrong_inventory(self):
        with self.assertRaises(ValueError):self.run_promotion(pin="0"*64)
        self.assertEqual(self.token_reads,0)
        self.race=True
        with self.assertRaises(ValueError):self.run_promotion()
        self.assertNotIn(m.PROJECT+"/deployments",self.calls)
        self.assertFalse(self.attempt.exists())

if __name__=="__main__":unittest.main(verbosity=2)
