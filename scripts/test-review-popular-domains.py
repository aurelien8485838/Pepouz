#!/usr/bin/env python3
import importlib.util
import json
from email.message import Message
from io import BytesIO
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("popular", Path(__file__).with_name("review-popular-domains.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class Popular(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.psl = Path(tmp.name)/"psl"
        self.psl.write_bytes(b"// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        import hashlib
        self.pin=hashlib.sha256(self.psl.read_bytes()).hexdigest()

    def test_exact_and_related_are_distinct(self):
        raw=b"1,example.com\n2,other.com\n3,foo.example.net\n4,invalid\n"
        r=m.screen({b"example.com",b"ads.other.com"},{b"other.com",b"ads.foo.example.net",b"unranked.com"},self.psl,self.pin,"ABCDE",raw,count=4)
        self.assertEqual(r["baseline"]["ranked_exact_matches"],1)
        self.assertEqual(r["baseline"]["related_registrable_domain_only"],1)
        self.assertEqual(r["additions"]["ranked_exact_matches"],1)
        self.assertEqual(r["additions"]["related_registrable_domain_only"],1)
        self.assertEqual(r["invalid_domain_rows"],1)
        self.assertFalse(r["benign_labels_attested"])
        self.assertFalse(r["false_positive_rate_established"])
        self.assertFalse(r["operational_approval"])
        self.assertNotIn("example.com",json.dumps(r))

    def test_strict_rank_integrity(self):
        for raw in (b"1,example.com\n3,other.com\n",b"1,example.com\n2,EXAMPLE.COM\n",
                    b"1,example.com\n",b"1,example.com\n2,other.com,extra\n"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                m.parse(raw,2)

    def test_acquire_only_two_official_urls(self):
        calls=[]
        def fetch(url, limit):
            calls.append((url,limit))
            return b"ABCDE\n" if url==m.ID_URL else b"1,example.com\n"
        with patch.object(m,"TOP",1):
            ident,raw=m.acquire(fetch)
        self.assertEqual((ident,raw),("ABCDE",b"1,example.com\n"))
        self.assertEqual(calls,[(m.ID_URL,128),("https://tranco-list.eu/download/ABCDE/1",m.MAX_RAW)])

    def test_invalid_id_never_used_as_url(self):
        calls=[]
        def fetch(url, limit):
            calls.append(url)
            return b"../other"
        with self.assertRaises(ValueError):
            m.acquire(fetch)
        self.assertEqual(calls,[m.ID_URL])

    def test_unrelated_domain_not_false_positive(self):
        r=m.screen({b"unranked.com"},{b"advert.test.com"},self.psl,self.pin,"ABCDE",b"1,example.com\n",count=1)
        self.assertFalse(r["additions"]["exact_match_review_required"])
        self.assertFalse(r["false_positive_rate_established"])

    def test_bounded_ranking_transport(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "filter-lab"))
        self.addCleanup(sys.path.pop, 0)
        class Reply(BytesIO):
            def __init__(self, data, headers, status=200):
                super().__init__(data)
                self.status = status
                self.headers = Message()
                for name, value in headers:
                    self.headers.add_header(name, value)
                self.chunked = self.headers.get("Transfer-Encoding") == "chunked"
        class Connection:
            def __init__(self, response):
                self.response = response
                self.transport = self
            def request(self, *args, **kwargs): pass
            def settimeout(self, value): pass
            def remaining(self): return 1
            def getresponse(self): return self.response
            def close(self): pass
        def fetch(data, headers, limit=8):
            return m.download(m.ID_URL, limit, connect=lambda *_: Connection(Reply(data, headers)))
        self.assertEqual(fetch(b"ABCDE", [("Content-Length","5")]), b"ABCDE")
        self.assertEqual(fetch(b"ABCDE", [("Transfer-Encoding","chunked")]), b"ABCDE")
        for data, headers in ((b"ABC", [("Content-Length","5")]),
                (b"ABCDEFGHI", [("Transfer-Encoding","chunked")]),
                (b"ABCDE", [("Transfer-Encoding","chunked"),("Content-Length","5")]),
                (b"ABCDE", [])):
            with self.subTest(headers=headers), self.assertRaises(m.RankingFetchError):
                fetch(data,headers)
        for location in ("https://evil.example/top-1m-id", "/download/ABCDE/100000"):
            with self.assertRaises(m.RankingFetchError):
                m.download(m.ID_URL,8,connect=lambda *_:Connection(Reply(b"",[("Location",location)],302)))

    def test_overlap_cohort_rejected(self):
        with self.assertRaises(ValueError):
            m.screen({b"example.com"},{b"example.com"},self.psl,self.pin,"ABCDE",b"1,example.com\n",count=1)

if __name__=="__main__":
    unittest.main(verbosity=2)
