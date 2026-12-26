#!/usr/bin/env python3
"""Measure the French warning against a hand-checked witness (Red Flag Domains, CC BY-NC-SA: compared, never copied)."""
import asyncio, json, random, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import france as f, lists as m
folder = Path(sys.argv[1]); days = {p.name[:8]: f.created(p.read_text(errors="replace")) for p in sorted(folder.glob("*_CREA_fr.txt"))}
new = set().union(*days.values()); rfd = {l.strip().lower() for l in (folder / "rfd.txt").read_text().splitlines()}
rfd_new = rfd & new; ours = {d: r for d in new if (r := f.suspect(d))}; both = set(ours) & rfd
import hashlib
test = {d for d in new if hashlib.sha256(d.encode()).digest()[0] % 2}   # names never looked at while writing the rules
services = {d for d in rfd_new & test if __import__("re").search(r"ameli|cpam|impot|gouv|ants\b|antai|prefect|dgfip|urssaf|caf\b|colis|chrono|poste|relay|dpd|dhl|ups\b|fedex|banq|bnp|credit|cetelem|cofidis|sofinco|epargne|bourso|fortuneo|revolut|paypal|orange|sfr|bouygues|edf|engie|leboncoin|vinted|netflix|amazon|apple|icloud|google|microsoft|doctolib|vitale|amende", d)}
print("CONTROLE", json.dumps({"services imités selon le témoin": len(services), "trouvés": len(services & set(ours)), "nous": len(set(ours) & test), "communs": len(both & test)}, ensure_ascii=False))
print("FRANCE", json.dumps({"jours": len(days), "nouveaux": len(new), "témoin": len(rfd_new), "nous": len(ours), "communs": len(both)}, ensure_ascii=False))
OPEN, CF, CB = ("8.8.8.8", "9.9.9.10", "1.1.1.1"), ("1.1.1.2", "1.0.0.2"), ("185.228.168.9", "185.228.169.9")
ask = lambda n, s, **k: asyncio.run(m.ask_all(n, s, **k)); off = lambda r: r in ("gone", "null", "empty")
for label, group in (("nous et témoin", both), ("nous seuls", set(ours) - rfd), ("témoin seul", rfd_new - set(ours)), ("ordinaires", set(random.Random(1).sample(sorted(new - rfd - set(ours)), 400)))):
    group = sorted(group)[:900]; alive = {n for n, r in ask(group, OPEN).items() if r == "alive"}; a = ask(alive, CF, at_once=40); b = ask(alive, CB, at_once=20, tries=6)
    print("DNS", label, json.dumps({"noms": len(group), "vivants": len(alive), "bloqués Cloudflare": sum(off(r) for r in a.values()), "bloqués CleanBrowsing": sum(off(r) for r in b.values())}, ensure_ascii=False))
for d in sorted(set(ours) - rfd): print("NOUS", d, ours[d], sep="\t")
for d in sorted(rfd_new - set(ours)): print("TEMOIN", d, sep="\t")
