#!/usr/bin/env python3
"""One pass of both automatic lists, threats and advertising. Without --publish: everything except the upload."""
import argparse
import base64
import calendar
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ads
import threats as t

PROJECT = "pepouz-listes"
HOST = f"https://{PROJECT}.pages.dev/"
ROUTE = "/accounts/81b4e8b5cc7a09489833801fdc27619e/pages/projects/" + PROJECT
HEADERS = b"/*\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n  Access-Control-Allow-Origin: *\n"


def script(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


class Straight(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None


def fetch(name, attempts=3):
    """Bytes, or None when the host says that the file does not exist."""
    for i in range(attempts):
        try:
            with urllib.request.build_opener(Straight()).open(urllib.request.Request(HOST + name, headers={"User-Agent": "Pepouz-Filter-Lab/1.0", "Cache-Control": "no-cache"}), timeout=20) as r:
                data = r.read(4194305)
            if len(data) > 4194304: raise t.Refused("hosted file too large")
            return data
        except urllib.error.HTTPError as e:
            if e.code == 404: return None
        except OSError: pass
        time.sleep(5 * (i + 1))
    raise t.Refused("host unreachable")


def newborn(name):
    try: return fetch(name, 1)
    except t.Refused: return None


def hosted(folder=None, first=False):
    """What is online; a rehearsal reads the same files from a folder."""
    read = (lambda n: (folder / n).read_bytes() if (folder / n).is_file() else None) if folder else newborn if first else fetch
    def pair(*names):
        files = {n: read(n) for n in names}
        if all(v is None for v in files.values()): return None
        if files[names[0]] is None or files[names[1]] is None: raise t.Refused("incomplete host")
        return {n: v or b"" for n, v in files.items()}
    return pair(t.BODY, t.MANIFEST, t.DATES), pair(ads.BODY, ads.MANIFEST)


def tried(folder):
    """Today's proposal; "" when the trial broke a site or saw too few of them; None without any trial."""
    try:
        verdict = json.loads((folder / "verdict.json").read_text()); text = (folder / "ads-sure.txt").read_text()
        return text if verdict["sites"] >= 100 and verdict["cassés"] == [] else ""
    except (OSError, ValueError, KeyError, TypeError): return None


def defensive(names):
    """Names whose servers belong to a brand-protection company. No answer changes nothing."""
    def ask(n):
        try: said = subprocess.run(["dig", "+short", "+time=3", "+tries=2", "NS", n], capture_output=True, text=True, timeout=15).stdout
        except (OSError, subprocess.TimeoutExpired): return n, False
        return n, any(t.DEFENSIVE.search(l) for l in said.splitlines())
    with concurrent.futures.ThreadPoolExecutor(16) as pool: return {n for n, yes in pool.map(ask, sorted(names)) if yes}


def references(src):
    """Test of one name against known sites and shared suffixes, or None when a reference is missing or strange."""
    try:
        suffixes, popular = script("security-feed-suffixes"), script("review-popular-domains")
        psl = src / "psl.dat"; rules = suffixes.load(psl, hashlib.sha256(psl.read_bytes()).hexdigest(), conservative=False)
        raw = (src / "tranco.csv").read_bytes(); ranking = popular.parse(raw, len(raw.splitlines()))
        known = {n.decode() if isinstance(n, bytes) else n for n in (ranking[0] if isinstance(ranking, tuple) else ranking)}
        root = lambda n: suffixes.registrable(n, rules)
        if len(known) < 90000 or not {"google.com", "facebook.com"} <= known or root("a.b.co.uk") != "b.co.uk": raise ValueError
        exempt = {l for l in (ROOT / "filter-lab/supplement/exceptions.txt").read_text().splitlines() if l and l[0] != "#"}
        return lambda n: bool(root(n)) and root(n) not in known and n not in exempt and root(n) not in exempt and not suffixes.blocked(n, rules)
    except (OSError, ValueError, KeyError): return None


def news(src, now):
    """What the sources say today. A missing source brings nothing; it never removes anything."""
    days, announced, missing = {}, set(), []
    for f in sorted((src / "afnic").glob("*_CREA_fr.txt")):
        days[calendar.timegm(time.strptime(f.name[:8], "%Y%m%d")) * 1000] = t.france.created(f.read_text(errors="replace"))
    if len(days) < 30 or min(map(len, days.values())) == 0: missing.append("Afnic incomplète")
    try:
        hot = json.loads((src / "hotlist.json").read_text())["primary"]
        announced = {t.lists.clean(n) for n in hot["added"] if isinstance(n, str)} - {None}
        gone = {t.lists.clean(n) for n in hot.get("removed", []) if isinstance(n, str)} - {None}
    except (OSError, ValueError, KeyError, TypeError): gone = set(); missing.append("PhishDestroy absente")
    return t.candidates(days, announced, now), gone, missing


# ---- Cloudflare Pages, direct upload. Sending the same list twice changes nothing, so a doubtful answer is simply read back.

def upload(files, token, create=False):
    pages = script("deploy-g4-reviewed")
    def call(path, bearer, body=None, kind="application/json"):
        if path not in {ROUTE, ROUTE.rsplit("/", 1)[0], ROUTE + "/upload-token", ROUTE + "/deployments"} | pages.ASSETS or not re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}", bearer): raise t.Refused("route")
        try:
            with urllib.request.build_opener(Straight()).open(urllib.request.Request(pages.API + path, data=body, headers={"Authorization": "Bearer " + bearer, "Content-Type": kind}), timeout=30) as r:
                said = json.loads(r.read(2097152))
        except (OSError, ValueError): raise t.Refused("Cloudflare request") from None      # no token, header or answer in the log
        if said.get("success") is not True: raise t.Refused("Cloudflare refusal")
        return said.get("result")
    if create:
        # Once, with the owner's agreement: the separate free site. Already there is not an error; the check below decides.
        try: call(ROUTE.rsplit("/", 1)[0], token, json.dumps({"name": PROJECT, "production_branch": "main"}).encode())
        except t.Refused as e: print("CRÉATION", e)
    project = call(ROUTE, token)
    if project.get("name") != PROJECT or project.get("subdomain") != PROJECT + ".pages.dev" or project.get("source"): raise t.Refused("unexpected project")
    jwt = call(ROUTE + "/upload-token", token)["jwt"]; assets, mapping = {}, {}
    for name, data in files.items():
        encoded = base64.b64encode(data); key = pages.asset_key(encoded); mapping["/" + name] = key
        assets[key] = {"key": key, "value": encoded.decode(), "base64": True, "metadata": {"contentType": "text/plain; charset=utf-8"}}
    post = lambda path, obj: call(path, jwt, json.dumps(obj).encode())
    absent = post("/pages/assets/check-missing", {"hashes": list(assets)})
    if absent: post("/pages/assets/upload", [assets[k] for k in absent])
    post("/pages/assets/upsert-hashes", {"hashes": list(assets)})
    edge = uuid.uuid4().hex; payload = b""
    for name, value, extra in (("manifest", json.dumps(mapping).encode(), ""), ("branch", project["production_branch"].encode(), ""), ("_headers", HEADERS, '; filename="_headers"')):
        payload += f'--{edge}\r\nContent-Disposition: form-data; name="{name}"{extra}\r\n\r\n'.encode() + value + b"\r\n"
    call(ROUTE + "/deployments", token, payload + f"--{edge}--\r\n".encode(), "multipart/form-data; boundary=" + edge)


def watch(threats, advertising, public, ads_public, essential, now):
    """What a phone will find. Needs no secret: anyone can run it."""
    if threats is None: raise t.Refused("no threat list online")
    sequence, expires, names = t.verified(threats, public); said = {"menaces": {"génération": sequence, "noms": len(names), "heures restantes": (expires - now) // 3600000}}
    if expires - now < 3 * t.DAY or t.cuts(names, essential): raise t.Refused("the threat list online needs attention")
    if advertising:
        sequence, expires = t.authentic(advertising[ads.BODY], advertising[ads.MANIFEST], ads_public, ads.FAMILY); found = ads.rules(advertising[ads.BODY].decode("ascii"))
        said["pubs"] = {"génération": sequence, "règles": len(found), "jours restants": (expires - now) // t.DAY}
        ads.bounded(found, found, essential)
        if expires - now < 10 * t.DAY: raise t.Refused("the advertising list online needs attention")
    print("SURVEILLANCE", json.dumps(said, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(); [p.add_argument("--" + n, required=True, type=Path) for n in ("sources", "out", "public", "ads-public")]
    [p.add_argument("--" + n, type=Path) for n in ("key", "ads-key", "trial", "mandate", "rehearsal")]
    p.add_argument("--first", action="store_true"); p.add_argument("--publish", action="store_true"); a = p.parse_args()
    if a.publish and a.rehearsal: raise t.Refused("a rehearsal never publishes")
    now = time.time_ns() // 1000000; public, ads_public = a.public.read_bytes(), a.ads_public.read_bytes(); here = Path(__file__).resolve().parent
    essential = t.essentials((here / "never-blocked.txt").read_text()); threats, advertising = hosted(a.rehearsal, a.first)
    if a.key is None: watch(threats, advertising, public, ads_public, essential, now); return 0
    found, gone, missing = news(a.sources, now); allowed = references(a.sources)
    if allowed is None: missing.append("références absentes")
    else: found = {n: v for n, v in found.items() if allowed(n)}
    held = defensive({n for n, v in found.items() if v[1] == "france"}); found = {n: v for n, v in found.items() if n not in held}
    withdrawn = gone | held | t.essentials((a.sources / "retirer.txt").read_text())
    files, report = t.step(threats, found, allowed, withdrawn, essential, now, a.key, public, (here / "SOURCES.txt").read_bytes(), os.environ, a.first)
    print("MENACES", json.dumps(dict(report, défensifs=len(held), manquant=missing), ensure_ascii=False)); worry = "refus" in report or bool(missing)
    changed = files is not None; files = files or dict(threats, **{t.CREDITS: (here / "SOURCES.txt").read_bytes()})
    # The advertising half exists once the owner's root has signed the open mandate. Its failure never holds the threats back.
    if a.mandate and a.mandate.is_file():
        try:
            wire = a.mandate.read_bytes(); der = t.openssl("pkey", "-pubin", "-outform", "DER", data=ads_public)
            former = next((ROOT / "filter-lab/production-ads/epochs").glob("4/seed-hosting/signed-advertising-domains.txt")).read_text()
            new, said = ads.step(advertising, former, tried(a.trial) if a.trial else None, essential, now, a.ads_key, ads_public, ads.mandate(wire, now, hashlib.sha256(der).hexdigest()), os.environ)
            print("PUBS", json.dumps(said, ensure_ascii=False)); worry |= "refus" in said; changed |= new is not None
            files.update(new or advertising); files[ads.MANDATE] = wire
        except (t.Refused, ValueError, IndexError, StopIteration) as e:
            print("PUBS REFUS", e); worry = True
            if advertising: files.update(advertising); files[ads.MANDATE] = a.mandate.read_bytes()
    elif advertising: raise t.Refused("an advertising list is online without its mandate")
    if changed:
        a.out.mkdir(parents=True, exist_ok=True)
        for n, data in files.items(): (a.out / n).write_bytes(data)
        if a.publish: send(files, a.first)
    # A held step or a missing source is worth a message to the owner, once the protection itself is safe.
    return 1 if worry else 0


def send(files, create=False):
    for tour in range(2):
        try: upload(files, os.environ["CLOUDFLARE_API_TOKEN"], create and tour == 0)
        except t.Refused as e: print("ENVOI", e)
        for _ in range(8):
            time.sleep(5)
            try:
                if all(fetch(n, 1) == data for n, data in files.items()): print("PUBLIÉE ET RELUE"); return
            except t.Refused: pass
    raise t.Refused("publication not confirmed")


if __name__ == "__main__":
    try: sys.exit(main())
    except t.Refused as e: sys.exit("REFUS " + str(e))
