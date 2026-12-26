import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "threats"))
import threats as t
import threats_run as run

NOW = 1800000000000
ALL = lambda n: True


class ThreatsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(); cls.dir = pathlib.Path(cls.tmp.name); cls.env = dict(os.environ, PEPOUZ_THREATS_KEY_PASSPHRASE="essai-jetable-123")
        for name in ("key", "other"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-aes-256-cbc", "-pass", "env:PEPOUZ_THREATS_KEY_PASSPHRASE", "-out", cls.dir / name], env=cls.env, check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", cls.dir / name, "-passin", "env:PEPOUZ_THREATS_KEY_PASSPHRASE", "-pubout", "-out", cls.dir / (name + ".pub")], env=cls.env, check=True, capture_output=True)
        cls.pub = (cls.dir / "key.pub").read_bytes()

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def step(self, hosted, found, allowed=ALL, withdrawn=(), essential=("bank.example.org",), now=NOW, first=False, key="key"):
        return t.step(hosted, found, allowed, set(withdrawn), set(essential), now, self.dir / key, self.pub, b"c", self.env, first)

    def first(self, *names): return self.step(None, {n: (NOW, "france") for n in names}, first=True)[0]

    def test_first_then_daily(self):
        self.assertRaises(t.Refused, self.step, None, {"a1.com": (NOW, "france")})
        files = self.first("a1.com", "b1.fr"); self.assertEqual(t.verified(files, self.pub), (1, NOW + t.LIFE_MS, {"a1.com", "b1.fr"}))
        self.assertLess(t.LIFE_MS, 7 * t.DAY)
        self.assertRaises(t.Refused, self.step, files, {}, first=True)
        same, report = self.step(files, {}); self.assertIsNone(same); self.assertEqual(report["état"], "RIEN À CHANGER")
        again, report = self.step(files, {}, now=NOW + 2 * t.DAY); self.assertEqual(t.verified(again, self.pub), (2, NOW + 2 * t.DAY + t.LIFE_MS, {"a1.com", "b1.fr"}))
        more, report = self.step(again, {"c1.com": (NOW + 2 * t.DAY, "phishdestroy")}, withdrawn=["a1.com"], now=NOW + 2 * t.DAY)
        self.assertEqual((t.verified(more, self.pub)[0], t.verified(more, self.pub)[2], report["ajouts"], report["retraits"]), (3, {"b1.fr", "c1.com"}, 1, 1))
        # Sixty days later the first names are gone; the dates travelled with the list.
        old, _ = self.step(more, {"d1.com": (NOW + 61 * t.DAY, "phishdestroy")}, now=NOW + 61 * t.DAY); self.assertEqual(t.verified(old, self.pub)[2], {"c1.com", "d1.com"})

    def test_bad_day_keeps_yesterday(self):
        files = self.first("a1.com", "b1.fr")
        for found in ({f"x{i}.com": (NOW, "phishdestroy") for i in range(t.MAX_NEW + 1)}, {"bank.example.org": (NOW, "france")}, {"example.org": (NOW, "phishdestroy")}):
            out, report = self.step(files, found, now=NOW + 2 * t.DAY); self.assertIn("refus", report); self.assertEqual(t.verified(out, self.pub)[2], {"a1.com", "b1.fr"})
        out, report = self.step(files, {"example.org": (NOW, "phishdestroy")}, withdrawn=["a1.com"]); self.assertEqual(t.verified(out, self.pub)[2], {"b1.fr"})
        # Without the reference lists nothing new enters, nothing leaves.
        out, report = self.step(files, {"new1.com": (NOW, "france")}, allowed=None, now=NOW + 2 * t.DAY); self.assertEqual(t.verified(out, self.pub)[2], {"a1.com", "b1.fr"})
        # A list already online that would cut a service cannot be signed again.
        self.assertRaises(t.Refused, self.step, files, {"example.org": (NOW, "france")}, essential=("www.a1.com", "bank.example.org"))
        self.assertRaises(t.Refused, self.step, None, {}, first=True)

    def test_host_is_never_trusted(self):
        files = self.first("a1.com", "b1.fr")
        for change in ({t.BODY: b"a1.com\n"}, {t.BODY: b"b1.fr\na1.com\n"}, {t.MANIFEST: files[t.MANIFEST][:-2] + b"\n"}, {t.MANIFEST: files[t.MANIFEST].replace(b"\n1\n", b"\n9\n", 1)}, {t.MANIFEST: b"x"}):
            self.assertRaises((t.Refused, ValueError), t.verified, dict(files, **change), self.pub)
        self.assertRaises(t.Refused, t.verified, files, (self.dir / "other.pub").read_bytes())
        self.assertRaises(t.Refused, self.step, files, {"c1.com": (NOW, "france")}, key="other")     # signed by a key the phones do not know
        lying = dict(files, **{t.DATES: b"a1.com\t0\tfrance\nb1.fr\tabc\tfrance\nintrus.com\t1\tfrance\n\xff\n"})
        out, _ = self.step(lying, {"c1.com": (NOW, "france")}); self.assertEqual(t.verified(out, self.pub)[2], {"b1.fr", "c1.com"})
        wrong = dict(self.env, PEPOUZ_THREATS_KEY_PASSPHRASE="autre"); self.assertRaises(t.Refused, t.sign, b"x", self.dir / "key", wrong)

    def test_filters(self):
        found = t.candidates({NOW - t.DAY: {"ameli-remboursement.fr", "boulangerie.fr"}, NOW: {"ameli-remboursement.fr"}}, {"evil.com"}, NOW)
        self.assertEqual(found, {"ameli-remboursement.fr": (NOW - t.DAY, "france"), "evil.com": (NOW, "phishdestroy")})
        self.assertTrue(t.DEFENSIVE.search("ns1.nameshield.net.") and t.DEFENSIVE.search("dns1.cscdns.net.")); self.assertFalse(t.DEFENSIVE.search("dns10.ovh.net.") or t.DEFENSIVE.search("mycscdns.net."))
        essential = t.essentials((HERE / "threats/never-blocked.txt").read_text()); self.assertGreater(len(essential), 100)
        self.assertEqual(t.cuts({"gouv.fr"}, {"impots.gouv.fr", "ameli.fr"}), ["impots.gouv.fr"])

    def test_sources_may_fail(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d); (src / "afnic").mkdir()
            self.assertEqual(run.news(src, NOW), ({}, set(), ["Afnic incomplète", "PhishDestroy absente"])); self.assertIsNone(run.references(src))
            (src / "hotlist.json").write_text(json.dumps({"primary": {"added": ["Evil.com", "pas un nom", 4], "removed": ["ok.com"]}}))
            for i in range(30): (src / "afnic" / f"202611{i + 1:02d}_CREA_fr.txt").write_text("a.fr\n" if i else "suivi-colissimo.fr\n")
            found, gone, missing = run.news(src, NOW); self.assertEqual((set(found), gone, missing), ({"evil.com", "suivi-colissimo.fr"}, {"ok.com"}, []))
            (src / "psl.dat").write_text("com\n"); (src / "tranco.csv").write_text("1,google.com\n"); self.assertIsNone(run.references(src))

    def test_owner_key(self):
        import create_key
        with tempfile.TemporaryDirectory() as d:
            for bad in ("court", "phrase-secrète-assez-longue", "x" * 20 + "\n"): self.assertRaises(ValueError, create_key.create, pathlib.Path(d) / "k", bad)
            private, public, pin = create_key.create(pathlib.Path(d) / "k", "phrase jetable 123 !"); self.assertEqual(sorted(p.name for p in (pathlib.Path(d) / "k").iterdir()), sorted([private.name, public.name]))
            self.assertRaises(FileExistsError, create_key.create, pathlib.Path(d) / "k", "phrase jetable 123 !")
            pem = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", public], capture_output=True, check=True).stdout
            env = dict(os.environ, PEPOUZ_THREATS_KEY_PASSPHRASE="phrase jetable 123 !")
            files, _ = t.step(None, {"a1.com": (NOW, "france")}, ALL, set(), {"b.org"}, NOW, private, pem, b"c", env, True); self.assertEqual(t.verified(files, pem)[0], 1)

    def test_upload_keeps_to_its_own_project(self):
        seen = []
        class Answer:
            def __init__(self, v): self.v = v
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n): return json.dumps({"success": True, "result": self.v}).encode()
        def opened(req, timeout):
            path = req.full_url.split("/client/v4")[1]; seen.append((path, req.data, req.headers["Authorization"]))
            return Answer({run.ROUTE: {"name": run.PROJECT, "subdomain": run.PROJECT + ".pages.dev", "production_branch": "main"}, run.ROUTE + "/upload-token": {"jwt": "j" * 20},
                           "/pages/assets/check-missing": ["k" * 32], run.ROUTE + "/deployments": {"id": "1"}}.get(path))
        pages = run.script("deploy-g4-reviewed"); pages.asset_key = lambda b: "k" * 32
        with mock.patch.object(run.urllib.request, "build_opener", return_value=mock.Mock(open=opened)), mock.patch.object(run, "script", return_value=pages):
            run.upload({"menaces.txt": b"a1.com\n"}, "t" * 20)
        self.assertEqual([s[0] for s in seen], [run.ROUTE, run.ROUTE + "/upload-token", "/pages/assets/check-missing", "/pages/assets/upload", "/pages/assets/upsert-hashes", run.ROUTE + "/deployments"])
        self.assertTrue(run.ROUTE.endswith("/pepouz-menaces") and all("pepouze-filters" not in s[0] for s in seen))
        self.assertEqual({s[2] for s in seen if s[0].startswith("/pages")}, {"Bearer " + "j" * 20})
        with mock.patch.object(run.urllib.request, "build_opener", return_value=mock.Mock(open=lambda *a, **k: Answer({"name": "pepouze-filters"}))):
            self.assertRaises(t.Refused, run.upload, {}, "t" * 20)


if __name__ == "__main__": unittest.main()
