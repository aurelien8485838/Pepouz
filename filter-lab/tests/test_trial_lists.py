import pathlib
import struct
import sys
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "trial"))
import lists as m


def row(paths=(), types=("script",), sites=1, signs=(), cats=("presse",)): return {"signs": set(signs), "cats": set(cats), "paths": set(paths), "types": set(types), "sites": {str(i) for i in range(sites)}, "requests": 1}


class TrialTest(unittest.TestCase):
    def test_names(self):
        self.assertEqual(m.names("# x\n0.0.0.0 Ads.Example.com\ntracker.test.\n\n1.2.3.4\nhttp://a.b/c\nbad name here\n!c\nxn--e1a.com # why"),
                         ({"ads.example.com", "tracker.test", "xn--e1a.com"}, 3))
        for bad in ("com", "a..b", "-a.com", "a-.com", "é.com", "a" * 64 + ".com", "1.2.3.4", ""): self.assertIsNone(m.clean(bad), bad)

    def test_only_what_was_seen_convicts(self):
        self.assertEqual(m.judge("x.example.com", row(["/openrtb2/auction"], sites=3, signs=["page"]))[0], "block")
        self.assertEqual(m.judge("tracker.example.com", row(["/beacon"], ["ping"]))[0], "block")
        self.assertEqual(m.judge("x.example.com", row(["/p"], ["image"], signs=["invisible", "consentement", "page"]))[0], "block")
        # A frightening name, fame, a known family or the page address prove nothing alone.
        self.assertEqual(m.judge("ads.example.com", row(["/app.js"], ["ping"], sites=50, signs=["page", "temoin", "vide"]), family=True)[0], "keep")
        self.assertEqual(m.judge("x.example.com", row(["/events"], signs=["page"]))[0], "keep")
        for path in ("/roads/map", "/adsl", "/shadow", "/download/x.js", "/events-list.html", "/collection/1"): self.assertEqual(m.judge("x.example.com", row([path], sites=20, signs=["page", "temoin", "vide"]), family=True)[0], "keep", path)

    def test_a_host_also_needed_is_left_to_the_user(self):
        for extra in (dict(types=["script", "stylesheet"]), dict(types=["document"]), dict(paths=["/prebid.js", "/consent/v2"]), dict(paths=["/prebid.js", "/player/embed.js"]),
                      dict(paths=["/prebid.js", "/a/b.jpg"]), dict(paths=["/prebid.js", "/oauth/token"]), dict(cats=["banque"]), dict(cats=["public", "sante"])):
            self.assertEqual(m.judge("ads.example.com", row(**{"paths": ["/prebid.js"], **extra}))[0], "mixed", extra)
        self.assertEqual(m.judge("ads.example.com", row(["/prebid.js"]), spared=True)[0], "mixed")
        for host in ("ads.privacy-center.org", "ads-login.example.com", "cdn1.ads.com", "player.ads.com"): self.assertEqual(m.judge(host, row(["/prebid.js", "/beacon"]))[0], "mixed", host)
        self.assertEqual(m.judge("ads.recipay.com", row(["/prebid.js"]))[0], "block")

    def test_advertising_list(self):
        seen = {"rtb.new.com": row(["/bid"], sites=4, signs=["page"]), "covered.own.com": row(["/bid"], sites=4, signs=["page"]), "pay.shop.com": row(["/prebid.js"], sites=9),
                "known.com": row(["/ads/x", "/beacon"], sites=9), "ads.mix.com": row(["/ads/x", "/player/x"]), "ads.shop.com": row(["/ads/x"]), "www.known.com": row(["/ads/x"], signs=["invisible"]), "rtb.alone.com": row(["/bid"], sites=4, signs=["page"])}
        final, added, mixed, why = m.advertising({"old.com", "gone.com", "cmp.com", "x.own.com"}, {"e.own2.com"}, {"own.com"}, seen, {"cmp.com", "x.pay.shop.com", "pay.shop.com"}, {"gone.com"}, {"known.com"}, lambda host: host != "rtb.alone.com")
        self.assertEqual(final, {"old.com", "e.own2.com", "rtb.new.com"})
        self.assertEqual((set(added), set(mixed)), ({"rtb.new.com"}, {"known.com", "ads.mix.com", "ads.shop.com", "www.known.com", "rtb.alone.com"}))
        self.assertEqual((why["adaway exempte"], why["adaway disparue"], why["adaway déjà couverte"]), (1, 1, 1))

    def test_threat_list(self):
        root = lambda n: None if n == "co.uk" else ".".join(n.split(".")[-2:])
        kept, votes, why = m.threats({"a": {"evil.com", "bad.net", "co.uk", "login.known.com", "x.pages.dev", "ok.org"}, "b": {"evil.com"}}, {"bad.net"}, set(), {"ok.org"},
                                     {"known.com"}, root, lambda n: n.endswith(".pages.dev"), limit=2)
        self.assertEqual((kept, votes), (["bad.net", "evil.com"], {"bad.net": 2, "evil.com": 2}))
        self.assertEqual({k: why[k] for k in ("suffixe", "exempte", "hébergeur partagé", "site connu", "gardées")}, dict.fromkeys(("suffixe", "exempte", "hébergeur partagé", "site connu"), 1) | {"gardées": 2})
        self.assertEqual(m.threats({"a": {"a1.com", "b1.com", "c1.com"}}, {"c1.com"}, set(), set(), set(), root, lambda n: False, limit=1)[0], ["c1.com"])
        self.assertEqual(m.threats({"a": {"a1.com", "b1.com", "c1.com"}}, {"c1.com"}, {"b1.com"}, set(), set(), root, lambda n: False, limit=1)[0], ["b1.com"])

    def test_dead_names_need_three_days(self):
        state = {}
        for day in (1, 1, 1, 2): state = m.absent(state, ["a.com", "b.com"], day)
        self.assertEqual(state, {"a.com": [1, 2], "b.com": [1, 2]})
        self.assertEqual(m.absent(m.absent(state, ["a.com"], 3), ["a.com", "b.com"], 4), {"a.com": [2, 3, 4], "b.com": [4]})
        self.assertEqual(m.absent({"a.com": 3}, ["a.com"], 5), {"a.com": [5]})

    def test_change_and_breakage(self):
        self.assertEqual(m.change({"a", "b", "c", "d"}, {"a", "b", "c", "e"}), {"ajouts": 1, "retraits": 1, "part": 0.5})
        page = lambda site, n, status=200, f=1, b=3: 'PAGE {"site":"%s","status":%s,"bloques":%d,"a":{"n":%d,"f":%d}}' % (site, status, b, n, f)
        old = m.pages([page("same", 1000), page("thin", 1000), page("shut", 1000), page("refused", 90, 403), page("form", 900, 200, 4), page("robot", 1000), "PAGE {\"cat\":\"x\"}", "H x"])
        new = m.pages([page("same", 700), page("thin", 500), page("shut", 1000, 403), page("refused", 10, 403), page("form", 900, 200, 1), page("robot", 80, 403, 0, 0)])
        self.assertEqual(m.broken(old, new), ["form", "shut", "thin"])

    def test_observations(self):
        line = "H " + "\t".join(["presse", "a.fr", "RTB.X.com", "3", "script+ping", "-", "tiers", "", "/bid /x.js", "page+vide"])
        seen = m.observations([line, line.replace("a.fr", "b.fr"), line.replace("tiers", "own"), "PAGE {}", "H broken"])
        self.assertEqual(seen, {"rtb.x.com": {"sites": {"a.fr", "b.fr"}, "requests": 6, "types": {"script", "ping"}, "paths": {"/bid", "/x.js"}, "signs": {"page", "vide"}, "cats": {"presse"}}})

    def test_dns_answers(self):
        ident, q = m.question("a.com"); body = q[12:]
        def reply(code, *addresses):
            return struct.pack(">6H", ident, 0x8180 | code, 1, len(addresses), 0, 0) + body + b"".join(b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, 60, 4) + a for a in addresses)
        self.assertEqual([m.answer(reply(3)), m.answer(reply(0)), m.answer(reply(0, b"\0\0\0\0")), m.answer(reply(0, b"\x01\x02\x03\x04")), m.answer(reply(2))],
                         ["gone", "empty", "null", "alive", "error"])
        alias = b"\xc0\x0c" + struct.pack(">2HIH", 5, 1, 60, 2) + b"\xc0\x0c"
        self.assertEqual(m.answer(struct.pack(">6H", ident, 0x8180, 1, 2, 0, 0) + body + alias + b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"), "alive")


if __name__ == "__main__": unittest.main()
