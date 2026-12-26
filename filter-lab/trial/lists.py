"""Dry run of the autonomous lists: pure decisions, no key, no publication, no network except explicit DNS."""
import asyncio
import json
import random
import re
import struct
from collections import Counter

LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
NAME = re.compile(rf"(?=.{{4,253}}\Z){LABEL}(?:\.{LABEL})+")
IPV4 = re.compile(r"[0-9.]+")
SERVES_ADS = re.compile(r"prebid|openrtb|/bid(?:s|der)?(?:[/?_.-]|$)|bid-?request|/vast|/adserver|/ads?(?:[/._-]|$)|adsbygoogle|/rtb|cookie[_-]?sync|user-?sync")
MEASURES = re.compile(r"/beacons?(?:[/?.]|$)|/collect(?:[/?]|$)|/pixel|/track(?:er|ing)?(?:[/?.]|$)|/events?(?:[/?]|$)|/impression|/analytics|/telemetry|/b/ss/|/hits?(?:[/?]|$)|/stats?(?:[/?]|$)|pageview|hourlystat")
WORDS = frozenset("ad ads adserver adserv advertising bid bidder rtb prebid pixel stat stats metric metrics track tracker tracking analytics telemetry beacon".split())
# What a page needs in order to be read, watched, accepted, paid or signed in to.
NEEDED_PATH = re.compile(r"consent|cmp|gdpr|tcf|login|signin|oauth|captcha|challenge|player|\.m3u8|\.mpd|checkout|payment|/cart|/search|/font|recaptcha|/config(?:uration)?(?:[/?.]|$)", re.I)
NEEDED_TYPES = frozenset(("document", "stylesheet", "font", "media", "manifest", "texttrack"))
PICTURE = re.compile(r"\.(?:jpe?g|png|webp|svg|avif)(?:$|\?)|/image/", re.I)
NEEDED_NAME = re.compile(r"(?:^|[.-])(?:cmp|consent|privacy|login|auth|sso|account|pay|payment|checkout|player|video|captcha|secure|api|cdn\d*|static|assets|images?|img|fonts?)(?:[.-]|$)")
CAUTIOUS = frozenset(("banque", "public", "sante"))   # a name met only there waits for a person
ACCEPT = 5


def clean(value):
    """One lower-case host name, or None."""
    value = value.strip().lower().rstrip(".")
    return value if NAME.fullmatch(value) and not IPV4.fullmatch(value) else None


def names(text):
    """Plain or hosts format; comments ignored, anything unreadable counted and left out."""
    kept, refused = set(), 0
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if not words or line[:1] == "!":
            continue
        name = clean(words[-1]) if len(words) <= 2 else None
        if name:
            kept.add(name)
        else:
            refused += 1
    return kept, refused


def parents(name):
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def covered(name, exact, domains):
    return name in exact or any(p in domains for p in parents(name))


def observations(lines):
    """Everything seen while visiting, grouped by host. Hosts of the visited site itself are left out."""
    seen = {}
    for line in lines:
        if not line.startswith("H "):
            continue
        f = (line[2:].rstrip("\n").split("\t") + [""] * 10)[:10]
        host = clean(f[2])
        if host is None or f[6] != "tiers" or not f[3].isdecimal():
            continue
        row = seen.setdefault(host, {"sites": set(), "requests": 0, "types": set(), "paths": set(), "signs": set(), "cats": set()})
        row["cats"].add(f[0]); row["signs"].update(x for x in f[9].split("+") if x); row["sites"].add(f[1]); row["requests"] += int(f[3])
        row["types"].update(t for t in f[4].split("+") if t); row["paths"].update(p for p in f[8].split(" ") if p)
    return seen


def judge(host, row, family=False, spared=False):
    """('block' | 'mixed' | 'keep', score, reasons). A reason is something the host was seen doing, never a reputation."""
    score, why, signs = 0, [], row["signs"]
    def add(points, reason):
        nonlocal score
        score += points; why.append(reason)
    if any(SERVES_ADS.search(p) for p in row["paths"]): add(3, "sert de la publicité")
    if "enchere" in signs: add(3, "enchère")
    if any(MEASURES.search(p) for p in row["paths"]): add(2, "mesure")
    if "invisible" in signs: add(2, "image invisible")
    if "consentement" in signs: add(2, "reçoit le consentement publicitaire")
    proven = bool(why)
    if "page" in signs: add(1, "reçoit l'adresse de la page")
    if "temoin" in signs: add(1, "dépose un témoin")
    if "vide" in signs: add(1, "ne répond rien")
    if WORDS & set(re.split(r"[.-]", host.rsplit(".", 1)[0])): add(2, "nom")
    if family: add(2, "même société déjà bloquée")
    if len(row["sites"]) >= 3: add(1, "plusieurs sites")
    if row["types"] and row["types"] <= {"ping", "other"}: add(1, "envoie seulement")
    # Presence, fame or a frightening name prove nothing alone.
    if not proven or score < ACCEPT:
        return "keep", score, why
    needed = (spared or row["types"] & NEEDED_TYPES or row["cats"] and row["cats"] <= CAUTIOUS or NEEDED_NAME.search(host)
              or any(NEEDED_PATH.search(p) or PICTURE.search(p) for p in row["paths"]))
    return ("mixed" if needed else "block"), score, why


def advertising(adaway, own_exact, own_domains, seen, exempt, dead, popular, agreed=lambda host: True, root=lambda n: ".".join(n.split(".")[-2:])):
    """Our list: re-checked AdAway names, our own rules and what the visits prove. Exempt names always win."""
    reasons = Counter()
    exact = set()
    for name in adaway:
        if name in exempt: reasons["adaway exempte"] += 1
        elif name in dead: reasons["adaway disparue"] += 1
        elif covered(name, set(), own_domains): reasons["adaway déjà couverte"] += 1
        else: exact.add(name); reasons["adaway gardée"] += 1
    exact |= {n for n in own_exact if n not in exempt}
    added, mixed = {}, {}
    families, spared = {root(n) for n in exact | own_domains} - popular, {root(n) for n in exempt}
    for host, row in seen.items():
        if host in exempt or covered(host, exact, own_domains):
            continue
        verdict, score, why = judge(host, row, root(host) in families, root(host) in spared)
        # First trial, 26 December 2026: the machine alone would have blocked www.google.fr. No host of a known site any more.
        if verdict != "keep" and (host in popular or root(host) in popular):
            verdict = "mixed"; why = why + ["site connu"]
        # Nobody else blocks it: maybe we are first, maybe we are wrong. A person decides.
        if verdict == "block" and not agreed(host):
            verdict = "mixed"; why = why + ["aucun témoin"]
        if verdict == "block": added[host] = [score, why]
        elif verdict == "mixed": mixed[host] = [score, why]
    reasons["observées"] = len(added); reasons["mixtes"] = len(mixed)
    return exact | set(added), added, mixed, dict(reasons)


def threats(sources, confirm, recent, exempt, popular_roots, registrable, shared, limit=20000):
    """Recent phishing names. The newest come first, then those several sources agree on; a known or shared site is never listed."""
    votes = Counter(n for names_ in sources.values() for n in names_)
    reasons, kept = Counter(), []
    for name, count in votes.items():
        root = registrable(name)
        if root is None: reasons["suffixe"] += 1
        elif name in exempt or root in exempt: reasons["exempte"] += 1
        elif shared(name): reasons["hébergeur partagé"] += 1
        elif root in popular_roots: reasons["site connu"] += 1
        else: kept.append((-(count + (name in confirm) + 2 * (name in recent)), name))
    kept.sort()
    reasons["au-delà du plafond"] = max(0, len(kept) - limit); reasons["gardées"] = min(len(kept), limit)
    return [n for _, n in kept[:limit]], {n: -v for v, n in kept[:limit]}, dict(reasons)


def absent(before, gone, day):
    """Names found missing, with the days it happened. Three passes on one day count once; one answer clears the slate."""
    return {n: sorted(set(before.get(n, []) if isinstance(before.get(n), list) else []) | {day})[-3:] for n in gone}


def change(before, after):
    """Share of the served list that one step would replace: the figure the application itself would limit."""
    before, after = set(before), set(after)
    return {"ajouts": len(after - before), "retraits": len(before - after),
            "part": round((len(after - before) + len(before - after)) / max(1, len(before)), 4)}


def pages(lines):
    return {p["site"]: p for p in (json.loads(l[5:]) for l in lines if l.startswith("PAGE ")) if "site" in p}


def broken(before, after):
    """Sites that open with today's list and lose their substance with the proposal."""
    def size(page, part): return ((page.get(part) or {}).get("n") or 0)
    result = []
    for site in sorted(set(before) & set(after)):
        old, new = before[site], after[site]
        if old.get("status") != 200 or size(old, "a") < 400:
            continue
        # Refused before anything was blocked: the site turned the robot away, our list had no part in it.
        if new.get("status") in (403, 429) and not new.get("bloques"):
            continue
        if new.get("status") != 200 or size(new, "a") < size(old, "a") * 0.6 or ((old.get("a") or {}).get("f") or 0) > ((new.get("a") or {}).get("f") or 0) + 1:
            result.append(site)
    return result


# ---- DNS, over UDP, bounded and explicit

def question(name):
    ident = random.randrange(65536)
    return ident, struct.pack(">6H", ident, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack(">2H", 1, 1)


def answer(data):
    """('gone' | 'empty' | 'null' | 'alive'), reading the first address only."""
    if data[3] & 15 == 3: return "gone"
    if data[3] & 15: return "error"
    count, i = struct.unpack(">H", data[6:8])[0], 12
    while data[i]: i += data[i] + 1
    i += 5
    found = []
    for _ in range(count):
        while data[i] and data[i] < 192: i += data[i] + 1
        i += 2 if data[i] >= 192 else 1
        kind, _, _, length = struct.unpack(">2HIH", data[i:i + 10]); i += 10
        if kind == 1: found.append(data[i:i + 4])
        i += length
    if not found: return "empty"
    return "null" if all(a in (b"\0\0\0\0", b"\x7f\0\0\1") for a in found) else "alive"


class Client(asyncio.DatagramProtocol):
    def __init__(self): self.waiting = {}
    def datagram_received(self, data, _):
        future = self.waiting.pop(data[:2], None) if len(data) > 12 else None
        if future and not future.done(): future.set_result(data)


async def ask_all(wanted, servers, at_once=80, tries=4):
    """Each name to the given servers in turn until one answers."""
    loop = asyncio.get_running_loop()
    ends = [await loop.create_datagram_endpoint(Client, remote_addr=(s, 53)) for s in servers]
    gate, result = asyncio.Semaphore(at_once), {}
    async def one(k, name):
        async with gate:
            for t in range(tries):
                transport, client = ends[(k + t) % len(ends)]; ident, packet = question(name); key = struct.pack(">H", ident)
                future = loop.create_future(); client.waiting[key] = future; transport.sendto(packet)
                try:
                    said = answer(await asyncio.wait_for(future, 3))
                    if said != "error": result[name] = said; return
                except (asyncio.TimeoutError, IndexError, struct.error): client.waiting.pop(key, None)
            result[name] = "silent"
    await asyncio.gather(*(one(k, n) for k, n in enumerate(sorted(wanted))))
    for transport, _ in ends: transport.close()
    return result
