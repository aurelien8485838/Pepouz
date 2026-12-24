import argparse
import importlib.util
import pathlib
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import unittest

import ads_pages_worker as worker
import test_ads_pages_worker as fixture
import trust_policy as trust

ROOT=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("operator_cli",ROOT/"scripts/operate-ads-pages.py")
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)


class OperatorTest(fixture.WorkerTest):
    def test_local_operator_state_and_pending_recover(self):
        review=self.dir/"review";review.mkdir()
        entries={"root-public.pem":self.inputs["root_key"],"policy.json":self.inputs["policy_document"],
                 "policy.sig":self.inputs["policy_signature"],"authorization.json":self.inputs["authorization"],
                 "authorization.sig":self.inputs["authorization_signature"],"scope-v2.sig":self.inputs["scope_signature"],
                 "public_suffix_list.dat":self.inputs["psl"].read_bytes(),
                 **{f+"-public.pem":b for f,b in self.inputs["family_keys"].items()}}
        for n,b in entries.items():(review/n).write_bytes(b)
        record=self.dir/"record.json";record.write_bytes(trust.canonical(self.record))
        pin=worker.record_identity(self.record)
        a=argparse.Namespace(mode="initialize",state=self.dir/"state",record=record,review_dir=review,
            checkpoint_sha256=pin,allow_network=True,delegated_key=None,receipt_sha256=None,execute_reviewed_publication=False)
        clock=lambda:fixture.NOW;fetch=lambda n,l:self.public.get(n)
        self.assertEqual(cli.run(a,clock,fetch)["status"],"INITIALIZED_FROM_VERIFIED_HOST")
        with self.assertRaises(FileExistsError):cli.run(a,clock,fetch)
        a.mode="stage";a.record=None;a.delegated_key=self.fx.private["advertising"]
        result=cli.run(a,clock,fetch);self.assertEqual(result["status"],"STAGED_PRIVATE")
        receipt=result["checkpoint"]["pending_receipt_sha256"]
        self.assertEqual(cli.run(a,clock,fetch)["status"],"RECONCILE_REQUIRED")
        a.mode="publish";a.delegated_key=None;a.receipt_sha256=receipt
        self.assertEqual(cli.run(a,clock,fetch)["status"],"QUALIFICATION_ONLY")
        a.receipt_sha256="0"*64
        with self.assertRaises(ValueError):cli.run(a,clock,fetch)
        a.mode="status";self.assertEqual(cli.run(a,clock)["pending_receipt_sha256"],receipt)

for name in fixture.WorkerTest.__dict__:
    if name.startswith("test_"):setattr(OperatorTest,name,None)

if __name__=="__main__":unittest.main()
