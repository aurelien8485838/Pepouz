"""Initial migration exercises the real transport with an in-memory Pages host."""
import hashlib
from pathlib import Path
import tempfile
import unittest

import test_ads_initial_transition as fixture
import ads_initial_publish as publisher
import ads_initial_transition as transition
import ads_pages_layout as layout
import trust_policy as trust

NOW = fixture.NOW


class InitialPublishTest(fixture.TransitionTest):
    def setUp(self):
        super().setUp()
        msg, review, _, _ = self.request()
        wire = msg + self.fx.sign(msg, "advertising").hex().encode() + b"\n"
        assets, self.target, successor, report = transition.assemble(
            self.record, self.inputs, self.public, self.direct_public, self.direct_pin,
            self.expiry, wire, trust.digest(trust.canonical(review)), now_ms=NOW)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "handoff"
        self.directory.mkdir()
        self.attempt = Path(tmp.name) / "attempt.json"
        files = {"handoff.json": trust.canonical(report), "request.json": trust.canonical(review),
                 "seed-message.txt": msg, "next-worker-record.json": trust.canonical(successor)}
        files.update({"android/" + n: b for n, b in assets.items()})
        files.update({"hosting/" + n: b for n, b in self.target.items()})
        for n, data in files.items():
            path = self.directory / n
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
        self.pin = trust.digest(files["handoff.json"])
        self.live = dict(self.public)
        self.calls = []
        self.tokens = 0
        self.post_succeeds = True
        self.lose_response = False

    def token(self):
        self.tokens += 1
        return "fake-token-for-tests"

    def call(self, path, token, body=None, *args):
        self.calls.append(path)
        t = publisher.transport
        if path == t.PROJECT:
            return dict(name="pepouze-filters", subdomain="pepouze-filters.pages.dev", production_branch="main")
        if path == t.PROJECT + "/upload-token":
            return {"jwt": "fictional-token-for-tests"}
        if path == "/pages/assets/check-missing":
            return []
        if path == "/pages/assets/upsert-hashes":
            return {}
        if path == t.PROJECT + "/deployments":
            self.assertTrue(self.attempt.is_file())
            if self.post_succeeds:
                self.live = dict(self.target)
            if self.lose_response or not self.post_succeeds:
                raise RuntimeError("simulated lost response")
            return {"id": "test-deployment"}
        raise AssertionError(path)

    def invoke(self, **changes):
        kwargs = dict(clock_ms=lambda: NOW, allow_network=True, fetcher=lambda n, l: self.live.get(n),
                      call=self.call, key=lambda b: hashlib.sha256(b).hexdigest()[:32], sleep=lambda _: None)
        kwargs.update(changes)
        return publisher.activate(self.directory, self.pin, self.record, self.inputs, self.public,
                                  self.direct_public, self.direct_pin, self.attempt, self.token, **kwargs)

    def test_read_only_and_migration_gate(self):
        self.assertEqual(self.invoke()["status"], "QUALIFICATION_ONLY")
        with self.assertRaises(ValueError):
            self.invoke(consent=True)
        self.assertEqual((self.tokens, self.calls), (0, []))
        self.assertFalse(self.attempt.exists())

    def test_activation_then_readback_without_second_post(self):
        result = self.invoke(consent=True, migration_reviewed=True)
        self.assertTrue(result["worker_initialization_eligible"])
        self.assertEqual(result["status"], "PUBLIC_READBACK_VERIFIED")
        self.assertEqual(self.invoke()["status"], "ALREADY_PRESENT")
        self.assertEqual(self.tokens, 1)
        self.assertEqual(self.calls.count(publisher.transport.PROJECT + "/deployments"), 1)

    def test_uncertain_post_never_retried(self):
        self.post_succeeds = False
        with self.assertRaises(RuntimeError):
            self.invoke(consent=True, migration_reviewed=True)
        with self.assertRaises(ValueError):
            self.invoke(consent=True, migration_reviewed=True)
        self.assertEqual(self.tokens, 1)
        self.assertEqual(self.calls.count(publisher.transport.PROJECT + "/deployments"), 1)
        self.live = dict(self.target)
        self.assertTrue(self.invoke()["worker_initialization_eligible"])

    def test_lost_response_with_verified_target(self):
        self.lose_response = True
        result = self.invoke(consent=True, migration_reviewed=True)
        self.assertTrue(result["public_readback_verified"])
        self.assertTrue(result["worker_initialization_eligible"])

    def test_changed_handoff_or_live_snapshot_never_gets_token(self):
        original = self.pin
        self.pin = "0" * 64
        with self.assertRaises(ValueError):
            self.invoke(consent=True, migration_reviewed=True)
        self.pin = original
        self.live[layout.BODY] = b"changed.test\n"
        with self.assertRaises(ValueError):
            self.invoke(consent=True, migration_reviewed=True)
        self.live = dict(self.public)
        path = self.directory / "android" / layout.BODY
        path.write_bytes(b"changed.test\n")
        with self.assertRaises(ValueError):
            self.invoke(consent=True, migration_reviewed=True)
        self.assertEqual(self.tokens, 0)
        self.assertFalse(self.attempt.exists())

    def test_expired_predecessor_refused(self):
        with self.assertRaises((ValueError, RuntimeError)):
            self.invoke(clock_ms=lambda: NOW + 2 * fixture.DAY, consent=True, migration_reviewed=True)
        self.assertEqual(self.tokens, 0)
        self.live = dict(self.target)
        result = self.invoke(clock_ms=lambda: NOW + 2 * fixture.DAY)
        self.assertTrue(result["worker_initialization_eligible"])
        self.assertEqual(self.tokens, 0)


if __name__ == "__main__":
    unittest.main()
