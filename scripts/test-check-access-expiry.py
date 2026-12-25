#!/usr/bin/env python3
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("expiry", Path(__file__).with_name("check-access-expiry.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
NOW = m.moment("2027-01-01 00:00:00 UTC")
SECRET = "github_pat_" + "s" * 40


class ExpiryTest(unittest.TestCase):
    def run_main(self, env, fetch):
        out, pauses = io.StringIO(), []
        with contextlib.redirect_stdout(out):
            code = m.main(env, NOW, fetch, pauses.append)
        self.assertNotIn(SECRET, out.getvalue())
        return code, out.getvalue(), pauses

    def test_dates(self):
        self.assertEqual(NOW, 1798761600)
        for text in ("2027-01-01 01:00:00 +0100", "2027-01-01T00:00:00Z", "2026-12-31 19:00:00 -05:00", "2027-01-01T00:00:00.123Z"):
            self.assertEqual(m.moment(text), NOW)
        for text in ("", "soon", "2027-01-01", "2027-01-01 00:00:00", "2027-13-01 00:00:00 UTC"):
            with self.assertRaises(ValueError):
                m.moment(text)

    def test_github(self):
        for expiry, expected, code in (("2027-02-05 00:00:00 UTC", "VALID, 35 days", 0), ("2027-02-04 23:59:59 UTC", "RENEW_NOW, 34 days", 1),
                                       ("2026-12-31 00:00:00 UTC", "RENEW_NOW, -1 days", 1), (None, "NO_END_DATE", 0), ("garbage", "UNCONFIRMED", 1)):
            result, text, pauses = self.run_main({"PEPOUZ_STATE_TOKEN": SECRET}, lambda url, token: (200, expiry, b"{}"))
            self.assertEqual(result, code, text)
            self.assertIn("PEPOUZ_STATE_TOKEN: " + expected, text)
            self.assertEqual(pauses, [20] if expected == "UNCONFIRMED" else [])
        for status in (301, 401, 403, 404, 500):
            self.assertEqual(self.run_main({"PEPOUZ_ADS_STATE_TOKEN": SECRET}, lambda url, token: (status, None, b""))[0], 1)

    def test_cloudflare(self):
        env = {"CLOUDFLARE_API_TOKEN": SECRET}
        cases = (
            (lambda u, t: (200, None, b'{"success":true,"result":{"status":"active"}}'), "NO_END_DATE", 0),
            (lambda u, t: (200, None, b'{"success":true,"result":{"status":"active","expires_on":"2027-01-20T00:00:00Z"}}'), "RENEW_NOW, 19", 1),
            (lambda u, t: (200, None, b'{"success":true,"result":{"status":"active","expires_on":"2028-01-01T00:00:00Z"}}'), "VALID, 365", 0),
            (lambda u, t: (200, None, b'{"success":true,"result":{"status":"expired"}}'), "REFUSED", 1),
            (lambda u, t: (200, None, b'{"success":false}'), "REFUSED", 1),
            (lambda u, t: (200, None, b'<html>'), "UNCONFIRMED", 1),
            (lambda u, t: (401, None, b""), "UNREADABLE", 0))
        for fetch, state, code in cases:
            result, text, _ = self.run_main(env, fetch)
            self.assertEqual(result, code, text)
            self.assertIn(state, text)

    def test_every_access_is_checked_at_its_own_fixed_address(self):
        seen = []
        def fetch(url, token):
            seen.append((url, token))
            if token == "b":
                raise OSError("sensitive " + SECRET)
            return 200, "2027-12-01 00:00:00 UTC", b'{"success":true,"result":{"status":"active"}}'
        code, text, pauses = self.run_main(dict(zip(m.ACCESSES, "abc")), fetch)
        self.assertEqual((code, pauses), (1, [20]))
        self.assertEqual(seen, [(m.GITHUB, "a"), (m.GITHUB, "b"), (m.GITHUB, "b"), (m.CLOUDFLARE, "c")])
        self.assertEqual(text.count("\n"), 3)
        self.assertEqual(self.run_main({"PEPOUZ_STATE_TOKEN": ""}, fetch)[0], 2)

    def test_no_redirection_can_carry_the_token(self):
        self.assertIsNone(m.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
