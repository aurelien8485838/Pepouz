#!/usr/bin/env python3
"""One pass of the automatic threat list. Without --publish: everything except the upload."""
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
import threats as t

PROJECT = "pepouz-menaces"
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


def hosted(folder=None):
    """What is online; a rehearsal reads the same files from a folder."""
    read = (lambda n: (folder / n).read_bytes() if (folder / n).is_file() else None) if folder else fetch
    files = {n: read(n) for n in (t.BODY, t.MANIFEST, t.DATES)}
    if all(v is None for v in files.values()): return None
    if files[t.BODY] is None or files[t.MANIFEST] is None: raise t.Refused("incomplete host")
    files[t.DATES] = files[t.DATES] or b""
    return files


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

def upload(files, token):
    pages = script("deploy-g4-reviewed")
    def call(path, bearer, body=None, kind="application/json"):
        if path not in {ROUTE, ROUTE + "/upload-token", ROUTE + "/deployments"} | pages.ASSETS or not re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}", bearer): raise t.Refused("route")
        try:
            with urllib.request.build_opener(Straight()).open(urllib.request.Request(pages.API + path, data=body, headers={"Authorization": "Bearer " + bearer, "Content-Type": kind}), timeout=30) as r:
                said = json.loads(r.read(2097152))
        except (OSError, ValueError): raise t.Refused("Cloudflare request") from None      # no token, header or answer in the log
        if said.get("success") is not True: raise t.Refused("Cloudflare refusal")
        return said.get("result")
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


def main():
    p = argparse.ArgumentParser(); [p.add_argument("--" + n, required=True, type=Path) for n in ("sources", "out", "public")]
    p.add_argument("--key", type=Path); p.add_argument("--first", action="store_true"); p.add_argument("--publish", action="store_true"); p.add_argument("--rehearsal", type=Path); a = p.parse_args()
    if a.publish and a.rehearsal: raise t.Refused("a rehearsal never publishes")
    now = time.time_ns() // 1000000; public = a.public.read_bytes(); here = Path(__file__).resolve().parent
    online = hosted(a.rehearsal)
    if a.key is None:
        # Watch only: anyone can run this without a secret.
        if online is None: raise t.Refused("no list online")
        sequence, expires, names = t.verified(online, public)
        print("SURVEILLANCE", json.dumps({"génération": sequence, "noms": len(names), "heures restantes": (expires - now) // 3600000}, ensure_ascii=False))
        if expires - now < 3 * t.DAY or t.cuts(names, t.essentials((here / "never-blocked.txt").read_text())): raise t.Refused("the online list needs attention")
        return 0
    found, gone, missing = news(a.sources, now); allowed = references(a.sources)
    if allowed is None: missing.append("références absentes")
    else: found = {n: v for n, v in found.items() if allowed(n)}
    held = defensive({n for n, v in found.items() if v[1] == "france"}); found = {n: v for n, v in found.items() if n not in held}
    withdrawn = gone | held | t.essentials((a.sources / "retirer.txt").read_text())
    files, report = t.step(online, found, allowed, withdrawn, t.essentials((here / "never-blocked.txt").read_text()), now, a.key, public,
                           (here / "SOURCES.txt").read_bytes(), os.environ, a.first)
    print("MENACES", json.dumps(dict(report, défensifs=len(held), manquant=missing), ensure_ascii=False))
    if files:
        a.out.mkdir(parents=True, exist_ok=True)
        for n, data in files.items(): (a.out / n).write_bytes(data)
        if a.publish:
            for tour in range(2):
                try: upload(files, os.environ["CLOUDFLARE_API_TOKEN"])
                except t.Refused as e: print("ENVOI", e)
                for _ in range(8):
                    time.sleep(5)
                    try:
                        if all(fetch(n, 1) == files[n] for n in (t.BODY, t.MANIFEST)): print("PUBLIÉE ET RELUE"); break
                    except t.Refused: pass
                else: continue
                break
            else: raise t.Refused("publication not confirmed")
    # A held step or a missing source is worth a message to the owner, once the protection itself is safe.
    return 1 if "refus" in report or missing else 0


if __name__ == "__main__":
    try: sys.exit(main())
    except t.Refused as e: sys.exit("REFUS " + str(e))
