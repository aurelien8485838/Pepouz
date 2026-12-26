#!/usr/bin/env python3
"""One pass of the dry run. Reads files already downloaded by the workflow; writes a proposal and a report, nothing else."""
import argparse
import asyncio
import calendar
import hashlib
import importlib.util
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT / "filter-lab")]
import france
import lists as m

OPEN = ("8.8.8.8", "9.9.9.10", "1.1.1.1")          # answer everything
CLOUDFLARE, CLEANBROWSING = ("1.1.1.2", "1.0.0.2"), ("185.228.168.9", "185.228.169.9")  # the filters the application already uses
KNOWN = 100000        # the ranking read for "a site people open by itself"
DAY = 86400


def script(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


def feed(path):
    """Our own scoped format: exact names and whole domains."""
    lines = Path(path).read_text().splitlines()[1:]
    return {l[2:] for l in lines if l[:2] == "e:"}, {l[2:] for l in lines if l[:2] == "s:"}


def witness(path):
    found = set()
    for line in Path(path).read_text(errors="replace").splitlines():
        name = m.clean(line[2:-1] if line.startswith("||") and line.endswith("^") else line)
        if name: found.add(name)
    return found


def percent(part, whole): return round(100 * part / whole, 1) if whole else None


def blocked_by(result): return {n for n, r in result.items() if r in ("gone", "null", "empty")}


def protective_gain(sample):
    """Of names that do resolve, how many do the two filters of the application still let through?"""
    alive = {n for n, r in asyncio.run(m.ask_all(sample, OPEN)).items() if r == "alive"}
    one = asyncio.run(m.ask_all(alive, CLOUDFLARE, at_once=40)); two = asyncio.run(m.ask_all(alive, CLEANBROWSING, at_once=20, tries=6))
    judged = {n for n in alive if one[n] != "silent" and two[n] != "silent"}
    a, b = blocked_by(one) & judged, blocked_by(two) & judged
    return {"demandés": len(sample), "vivants": len(alive), "jugés": len(judged), "bloqués Cloudflare": percent(len(a), len(judged)),
            "bloqués CleanBrowsing": percent(len(b), len(judged)), "passent les deux": percent(len(judged - a - b), len(judged)),
            "passent Cloudflare": percent(len(judged - a), len(judged))}, sorted(judged - a - b)


def build(a):
    src, out, state = Path(a.sources), Path(a.out), Path(a.state)
    out.mkdir(parents=True, exist_ok=True); state.mkdir(parents=True, exist_ok=True)
    now = int(time.time()); report = {"date": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(now))}
    suffixes, popular = script("security-feed-suffixes"), script("review-popular-domains")
    psl = src / "psl.dat"; rules = suffixes.load(psl, hashlib.sha256(psl.read_bytes()).hexdigest(), conservative=False)
    root = lambda n: suffixes.registrable(n, rules)
    raw = (src / "tranco.csv").read_bytes(); ranking = popular.parse(raw, len(raw.splitlines()))
    ranking = set(ranking[0] if isinstance(ranking, tuple) else ranking)
    known = {n.decode() if isinstance(n, bytes) else n for n in ranking}
    exempt = {l for l in (ROOT / "filter-lab/supplement/exceptions.txt").read_text().splitlines() if l and l[0] != "#"}
    exact, domains = feed(src / "adaway/candidate.txt")
    own = [l for l in (ROOT / "filter-lab/supplement/pepouz.txt").read_text().splitlines() if l[:2] in ("e:", "s:")]
    own_exact = {l[2:] for l in own if l[0] == "e"}

    # What the visits show, kept thirty days: one quiet day must not remove a rule, nor one odd day create it.
    today = m.observations(l for f in sorted(Path(a.visits).glob("*.txt")) for l in f.read_text(errors="replace").splitlines())
    memory_file = state / "observations.json"
    memory = json.loads(memory_file.read_text()) if memory_file.exists() else {}
    for host, row in today.items():
        old = memory.get(host, {"first": now, "passes": 0, "sites": [], "types": [], "paths": [], "signs": [], "cats": []})
        memory[host] = {"first": old["first"], "last": now, "passes": old["passes"] + 1, "sites": sorted(set(old["sites"]) | row["sites"])[:200],
                        "signs": sorted(set(old.get("signs", [])) | row["signs"]), "cats": sorted(set(old.get("cats", [])) | row["cats"]),
                        "types": sorted(set(old["types"]) | row["types"]), "paths": sorted(set(old["paths"]) | row["paths"])[:40]}
    memory = {h: r for h, r in memory.items() if now - r["last"] <= 30 * DAY}
    memory_file.write_text(json.dumps(memory, sort_keys=True))
    seen = {h: {"sites": set(r["sites"]), "types": set(r["types"]), "paths": set(r["paths"]), "signs": set(r.get("signs", [])), "cats": set(r.get("cats", [])), "requests": 1} for h, r in memory.items()}
    # Dead means absent on each of the last three days tried, never after a single failed answer.
    dead_file = state / "dead.json"; dead_before = json.loads(dead_file.read_text()) if dead_file.exists() else {}
    listed = asyncio.run(m.ask_all(exact, OPEN))
    gone = m.absent(dead_before, [n for n, r in listed.items() if r == "gone"], now // DAY)
    dead_file.write_text(json.dumps(gone, sort_keys=True)); dead = {n for n, seen_days in gone.items() if len(seen_days) >= 3}

    witnesses = {f.stem: witness(f) for f in sorted((src / "witness").glob("*.txt"))}
    seconded = lambda host: any(p in names for names in witnesses.values() for p in m.parents(host))
    final, added, mixed, why = m.advertising(exact - own_exact, own_exact, domains, seen, exempt, dead, known, seconded, root)
    # Delay: what was first seen less than two days ago is announced, not applied.
    ripe = {h for h in added if now - memory[h]["first"] >= 2 * DAY}
    current = {"e:" + n for n in exact} | {"s:" + n for n in domains}
    proposal = {"e:" + n for n in final} | {"s:" + n for n in domains}
    agree = {h: [w for w, names in witnesses.items() if any(p in names for p in m.parents(h))] for h in added}
    bad = {h: r for h, r in seen.items() if sum(any(p in w for p in m.parents(h)) for w in witnesses.values()) >= 2}
    missed = sorted((h for h in bad if h not in exempt and h not in added and h not in mixed and not m.covered(h, exact, domains)), key=lambda h: -len(seen[h]["sites"]))
    report["pub"] = {"liste du jour": len(current), "proposition": len(proposal), "changement": m.change(current, proposal), "raisons": why,
                     "vus aujourd'hui": len(today), "en mémoire": len(memory), "disparues aujourd'hui": len(gone), "sans réponse": sum(r == "silent" for r in listed.values()),
                     "assez anciennes": len(ripe), "ajouts confirmés par un témoin": sum(bool(v) for v in agree.values()),
                     "pub selon deux témoins": len(bad), "dont déjà bloquée": sum(m.covered(h, exact, domains) for h in bad),
                     "dont trouvée seule": sum(h in added for h in bad), "dont mixte": sum(h in mixed for h in bad), "manquées": len(missed)}
    (out / "ads.txt").write_text("FORMAT-ESSAI\n" + "".join(l + "\n" for l in sorted(proposal)))
    # The list that could be published: tried with the others, but only what has been seen for two days.
    (out / "ads-sure.txt").write_text("pepouz:ads:scope:v1\n" + "".join(l + "\n" for l in sorted(proposal - {"e:" + h for h in set(added) - ripe})))
    (out / "ads-current.txt").write_text("FORMAT-ESSAI\n" + "".join(l + "\n" for l in sorted(current)))
    for host in sorted(added): print("AJOUT", host, *added[host][1], "| témoins:", len(agree[host]), "| sites:", len(seen[host]["sites"]), sep="\t")
    for host in sorted(mixed, key=lambda h: -len(seen[h]["sites"])): print("MIXTE", host, *mixed[host][1], len(seen[host]["sites"]), sep="\t")
    # Everything our list lets through today, for tuning and for a human eye.
    for host in sorted(seen):
        if not m.covered(host, exact, domains):
            r = seen[host]; print("VU", host, len(r["sites"]), "+".join(sorted(r["cats"])), "+".join(sorted(r["types"])), "+".join(sorted(r["signs"])), sum(any(p in w for p in m.parents(host)) for w in witnesses.values()),
                                  int(root(host) in {root(n) for n in exempt}), int(root(host) in {root(n) for n in exact | domains} - known), int(host in known), " ".join(sorted(r["paths"])[:6]), sep="\t")
    for host in missed[:120]: print("MANQUE", host, len(seen[host]["sites"]), "+".join(sorted(seen[host]["types"])), " ".join(sorted(seen[host]["paths"])[:3]), sep="\t")

    sources, unread = {}, {}
    for name in ("phishdestroy", "phishingdatabase"):
        f = src / (name + ".txt")
        if f.exists() and f.stat().st_size: sources[name], unread[name] = m.names(f.read_text(errors="replace"))
    confirm = m.names((src / "certpl.txt").read_text(errors="replace"))[0] if (src / "certpl.txt").exists() else set()
    hot = json.loads((src / "hotlist.json").read_text())["primary"]
    recent = {m.clean(n) for n in hot["added"]} - {None}
    protected = suffixes.PROTECTED | suffixes.ROOTS
    kept, votes, reasons = m.threats(sources, confirm, recent, exempt, known, root, lambda n: root(n) in protected or suffixes.blocked(n, rules))
    # The proposal itself: fresh names only, sixty days, because an old phishing site is dead or already blocked elsewhere.
    fresh_file = state / "fresh.json"; fresh = json.loads(fresh_file.read_text()) if fresh_file.exists() else {}
    withdrawn = {m.clean(n) for n in hot.get("removed", [])}
    fit = lambda n: n not in withdrawn and n not in exempt and root(n) and root(n) not in known and root(n) not in exempt and not suffixes.blocked(n, rules)
    for f in sorted((src / "afnic").glob("*_CREA_fr.txt")):
        day = int(calendar.timegm(time.strptime(f.name[:8], "%Y%m%d")))
        for name in france.created(f.read_text(errors="replace")):
            if name not in fresh and france.suspect(name): fresh[name] = [day, "france"]
    for name in recent: fresh.setdefault(name, [now, "phishdestroy"])
    fresh = {n: v for n, v in fresh.items() if now - v[0] <= 60 * DAY and fit(n)}
    fresh_file.write_text(json.dumps(fresh, sort_keys=True)); final_threats = sorted(fresh)
    french = {n for n, v in fresh.items() if v[1] == "france"}
    before_file = state / "threats.txt"; before = before_file.read_text().split() if before_file.exists() else []
    random.seed(now // DAY)
    pools = {"France": sorted(french), "récentes": sorted(set(final_threats) - french), "deux sources": [n for n in kept if votes[n] == 2 and n not in recent]}
    report["menaces"] = {"sources": {k: len(v) for k, v in sources.items()}, "illisibles": unread, "cert.pl": len(confirm), "récentes annoncées": len(recent),
                         "communes aux deux": len(set.intersection(*sources.values())) if len(sources) == 2 else None,
                         "grande liste": reasons, "proposition": len(final_threats), "dont France": len(french), "changement": m.change(before, final_threats) if before else None, "octets": sum(len(n) + 1 for n in final_threats), "gain": {}}
    for name in final_threats: print("MENACE", name, fresh[name][1], sep="\t")
    for label, pool in pools.items():
        figures, through = protective_gain(sorted(random.sample(sorted(pool), min(600, len(pool)))))
        report["menaces"]["gain"][label] = figures
        print("PASSENT", label, *through[:60], sep="\t")
    names_ = set().union(*sources.values()) if sources else set()
    print("CONNUS", *sorted(n for n in names_ if root(n) in known and n == root(n))[:300], sep="\t")
    before_file.write_text("\n".join(final_threats)); (out / "threats.txt").write_text("\n".join(final_threats) + "\n")
    print("RAPPORT " + json.dumps(report, ensure_ascii=False))
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1))


def compare(a):
    def load(folder): return [l for f in sorted(Path(folder).glob("*.txt")) for l in f.read_text(errors="replace").splitlines()]
    old, new = load(a.before), load(a.after); x, y = m.pages(old), m.pages(new)
    bad = m.broken(x, y); common = sum(x[s].get("status") == 200 and y[s].get("status") == 200 for s in set(x) & set(y))
    def count(lines): return Counter({"demandes": sum(int(l.split("\t")[3]) for l in lines if l.startswith("H ")), "bloquées": sum(int(l.split("\t")[3]) for l in lines if l.startswith("H ") and l.split("\t")[5] == "B")})
    print("COMPARAISON " + json.dumps({"sites ouverts les deux fois": common, "écarts": bad, "avant": count(old), "après": count(new)}, ensure_ascii=False))
    for s in bad: print("ECART", s, json.dumps(x[s], ensure_ascii=False), json.dumps(y[s], ensure_ascii=False), sep="\n ")
    if a.verdict:
        # First comparison: every site. Later ones: only the doubtful, and broken means different every time.
        f = Path(a.verdict); old = json.loads(f.read_text()) if f.exists() else {"sites": common, "cassés": bad}
        f.write_text(json.dumps({"sites": old["sites"], "cassés": [s for s in old["cassés"] if s in bad]}, ensure_ascii=False))
    if a.sites: Path(a.sites).write_text("autre " + " ".join(bad) + "\n" if bad else "")


if __name__ == "__main__":
    p = argparse.ArgumentParser(); sub = p.add_subparsers(dest="what", required=True)
    b = sub.add_parser("build"); [b.add_argument("--" + n, required=True) for n in ("sources", "visits", "state", "out")]
    c = sub.add_parser("compare"); [c.add_argument("--" + n, required=True) for n in ("before", "after")]; c.add_argument("--sites"); c.add_argument("--verdict")
    args = p.parse_args(); {"build": build, "compare": compare}[args.what](args)
