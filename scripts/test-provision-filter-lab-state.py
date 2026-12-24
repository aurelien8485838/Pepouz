#!/usr/bin/env python3
import copy
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("provision", pathlib.Path(__file__).with_name("provision-filter-lab-state.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class FakeGitHub:
    def __init__(self):
        self.user = {"login": p.OWNER, "plan": {"name": "free"}}
        self.repo = None
        self.actions = True
        self.pages = 404
        self.contents = [{"name": "README.md", "type": "file"}]
        self.releases = []
        self.writes = []
        self.refuse = {}
        self.stuck_actions = False
        self.malformed_draft = False

    def repo_value(self):
        return {"full_name": p.FULL, "private": True, "visibility": "private",
                "fork": False, "archived": False, "disabled": False,
                "description": p.DESCRIPTION, "has_pages": False,
                "permissions": {"admin": True}, "default_branch": "main"}

    def __call__(self, method, endpoint, body=None):
        if method != "GET":
            self.writes.append((method, endpoint, copy.deepcopy(body)))
        if (method, endpoint) in self.refuse:
            return self.refuse[method, endpoint], None
        if endpoint == "user":
            return 200, self.user
        if endpoint == p.REPO:
            return (200, self.repo) if self.repo else (404, None)
        if endpoint == "user/repos" and method == "POST":
            self.repo = self.repo_value()
            return 201, self.repo
        if endpoint.startswith(p.REPO + "/contents?"):
            return 200, self.contents
        if endpoint == p.REPO + "/pages":
            return self.pages, None
        if endpoint == p.REPO + "/actions/permissions":
            if method == "PUT":
                if not self.stuck_actions:
                    self.actions = body["enabled"]
                return 204, None
            return 200, {"enabled": self.actions}
        if endpoint == p.REPO + "/releases?per_page=100":
            return 200, self.releases
        if endpoint == p.REPO + "/releases" and method == "POST":
            draft = dict(body, id=42, assets=[])
            if self.malformed_draft:
                draft["draft"] = False
            self.releases.append(draft)
            return 201, draft
        raise AssertionError((method, endpoint))


class Tests(unittest.TestCase):
    def setUp(self):
        self.gh = FakeGitHub()

    def apply(self):
        return p.provision(self.gh, apply=True)

    def test_dry_run_no_creation(self):
        self.assertEqual(p.provision(self.gh)["status"], "CREATE_REQUIRED")
        self.assertEqual(self.gh.writes, [])

    def test_complete_and_idempotent(self):
        report = self.apply()
        self.assertEqual(report["status"], "READY_EMPTY")
        self.assertEqual(report["release_id"], 42)
        self.assertFalse(report["remote_state_enabled"])
        self.assertEqual(len(self.gh.writes), 3)
        self.assertTrue(self.gh.writes[0][2]["private"])
        self.assertTrue(self.gh.writes[0][2]["auto_init"])
        self.assertEqual(self.gh.writes[1][2], {"enabled": False})
        self.assertTrue(self.gh.writes[2][2]["draft"])
        self.assertEqual(self.apply(), report)
        self.assertEqual(len(self.gh.writes), 3)

    def test_already_provisioned_dry(self):
        self.apply()
        self.gh.writes.clear()
        self.assertEqual(p.provision(self.gh)["status"], "READY_EMPTY")
        self.assertEqual(self.gh.writes, [])

    def test_wrong_account(self):
        self.gh.user["login"] = "other"
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertFalse(self.gh.writes)

    def test_no_free_plan(self):
        for plan in ({}, {"name": "pro"}, None):
            self.gh.user["plan"] = plan
            with self.assertRaises(p.Refused):
                self.apply()
        self.assertFalse(self.gh.writes)

    def test_repo_access_denial_not_creation(self):
        self.gh.refuse["GET", p.REPO] = 403
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertFalse(self.gh.writes)

    def test_existing_unexpected_metadata(self):
        for key, value in [("private", False), ("visibility", "public"), ("fork", True),
                           ("description", "other"), ("has_pages", True), ("archived", True),
                           ("disabled", True), ("permissions", {"admin": False}),
                           ("default_branch", "main&extra=true")]:
            with self.subTest(key=key):
                self.gh.repo = self.gh.repo_value()
                self.gh.repo[key] = value
                with self.assertRaises(p.Refused):
                    self.apply()
                self.assertFalse(self.gh.writes)

    def test_unexpected_content(self):
        self.gh.repo = self.gh.repo_value()
        self.gh.contents.append({"name": "state.sqlite", "type": "file"})
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertFalse(self.gh.writes)

    def test_pages_unverifiable(self):
        self.gh.repo = self.gh.repo_value()
        for status in (200, 403, 429):
            self.gh.pages = status
            with self.assertRaises(p.Refused):
                self.apply()
        self.assertFalse(self.gh.writes)

    def test_failed_actions_disable_no_draft(self):
        self.gh.repo = self.gh.repo_value()
        self.gh.stuck_actions = True
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertEqual(len(self.gh.writes), 1)
        self.assertFalse(self.gh.releases)

    def test_existing_memory_refused(self):
        self.apply()
        self.gh.writes.clear()
        self.gh.releases[0]["assets"] = [{"name": "state-1.enc"}]
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertFalse(self.gh.writes)

    def test_existing_public_release_refused(self):
        self.apply()
        self.gh.writes.clear()
        self.gh.releases[0]["draft"] = False
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertFalse(self.gh.writes)

    def test_multiple_releases_refused(self):
        self.apply()
        self.gh.writes.clear()
        self.gh.releases *= 2
        with self.assertRaises(p.Refused):
            self.apply()
        self.assertFalse(self.gh.writes)

    def test_post_verification(self):
        self.gh.malformed_draft = True
        with self.assertRaises(p.Refused):
            self.apply()

    def test_interruption_after_creation(self):
        self.gh.refuse["PUT", p.REPO + "/actions/permissions"] = 403
        with self.assertRaises(p.Refused):
            self.apply()
        self.gh.refuse.clear()
        self.assertEqual(self.apply()["status"], "READY_EMPTY")
        self.assertEqual(sum(m == "POST" and e == "user/repos" for m, e, _ in self.gh.writes), 1)

    def test_http_parser(self):
        self.assertEqual(p.parse_response("HTTP/2.0 200 OK\r\nHeader: value\r\n\r\n{\"a\": 1}", 0), (200, {"a": 1}))
        self.assertEqual(p.parse_response("HTTP/2.0 404 Not Found\n\n{}", 1), (404, None))
        self.assertEqual(p.parse_response("HTTP/2 204 No Content\n\n", 0), (204, None))
        for output, code in [("", 1), ("not found", 1), ("HTTP/2 404\n\n{}", 0), ("HTTP/2 200\n\nno", 0)]:
            with self.assertRaises(p.Refused):
                p.parse_response(output, code)


if __name__ == "__main__":
    unittest.main()
