"""The automatic threat list: choose fresh names, bound them, sign them. The host is only a carrier, never trusted.

Everything the phone will check again is checked here first, with stricter limits."""
import hashlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "filter-lab" / "trial")]
import france
import lists

HEADER, SOURCE = "pepouze.security-feed.v1", "pepouz-menaces"
BODY, MANIFEST, DATES, CREDITS = "menaces.txt", "menaces-manifeste.txt", "menaces-dates.txt", "SOURCES.txt"
DAY = 86400000
KEEP_DAYS, LIFE_MS = 60, 13 * DAY // 2          # the phone refuses more than seven days
RENEW_BELOW_MS = 5 * DAY
MAX_NAMES, MAX_NEW, MAX_FIRST = 5000, 250, 1000 # the phone allows 20000 names and 500 new ones a day
# Companies that hold names for the brands themselves: such a name protects the public, it does not deceive it.
DEFENSIVE = re.compile(r"(?:^|\.)(?:markmonitor|cscdns|cscglobal|nameshield|safebrands|comlaude|brandshelter|ebrandservices|mm-?dns)\.", re.I)


class Refused(ValueError):
    pass


def openssl(*args, data=None, env=None):
    done = subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True, timeout=30, env=env)
    if done.returncode: raise Refused("openssl " + args[0])     # never print its messages: they may quote an argument
    return done.stdout


def canonical(sequence, expires, body, family=(HEADER, SOURCE)):
    return f"{family[0]}\n{family[1]}\n{sequence}\n{expires}\n{len(body)}\n{hashlib.sha256(body).hexdigest()}\n".encode("ascii")


def sign(message, key_file, environment, secret="PEPOUZ_THREATS_KEY_PASSPHRASE"):
    """The passphrase stays in the environment of this single process."""
    return openssl("dgst", "-sha256", "-sign", key_file, "-passin", "env:" + secret, data=message, env=environment)


def authentic(body, wire, public_pem, family=(HEADER, SOURCE)):
    """(sequence, expiry) of a signed pair. Expired is accepted: its sequence still counts."""
    fields = wire.decode("ascii").split("\n")
    if len(fields) != 8 or fields[7] or not all(re.fullmatch(r"[1-9][0-9]{0,18}", f) for f in fields[2:5]) or not re.fullmatch(r"[0-9a-f]{512,1024}", fields[6]):
        raise Refused("manifest format")
    sequence, expires = int(fields[2]), int(fields[3])
    message = canonical(sequence, expires, body, family)
    if ("\n".join(fields[:6]) + "\n").encode() != message: raise Refused("manifest differs from list")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "k").write_bytes(public_pem); (Path(tmp) / "s").write_bytes(bytes.fromhex(fields[6]))
        openssl("dgst", "-sha256", "-verify", Path(tmp) / "k", "-signature", Path(tmp) / "s", data=message)
    return sequence, expires


def verified(files, public_pem):
    """(sequence, expiry, names) of a hosted or freshly signed threat list."""
    body = files[BODY]; sequence, expires = authentic(body, files[MANIFEST], public_pem)
    names = body.decode("ascii").splitlines()
    if names != sorted(set(names)) or any(lists.clean(n) != n for n in names) or not body.endswith(b"\n"): raise Refused("list format")
    return sequence, expires, set(names)


def read_dates(raw, names):
    """Unsigned help beside the list: it can only shorten or keep the stay of a name already signed."""
    found = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        f = line.split("\t")
        if len(f) == 3 and f[0] in names and re.fullmatch(r"[0-9]{1,15}", f[1]) and f[2] in ("france", "phishdestroy"): found[f[0]] = (int(f[1]), f[2])
    return found


def essentials(text):
    return {l.strip() for l in text.splitlines() if l.strip() and l[0] != "#"}


def cuts(names, essential):
    return sorted(e for e in essential if any(p in names for p in lists.parents(e)))


def candidates(created_by_day, announced, now):
    """{name: (first day, source)}. created_by_day: {day in ms: Afnic names}."""
    found = {}
    for day, names in sorted(created_by_day.items()):
        for n in names:
            if n not in found and france.suspect(n): found[n] = (day, "france")
    for n in announced: found.setdefault(n, (now, "phishdestroy"))
    return found


def choose(previous, dates, found, allowed, withdrawn, now):
    """The next list. allowed(name) is None when the reference lists are missing: nothing new enters that day."""
    merged = {n: dates.get(n, (now - (KEEP_DAYS - 7) * DAY, "phishdestroy")) for n in previous}
    if allowed is not None:
        for n, v in found.items(): merged.setdefault(n, v)
    return {n: v for n, v in merged.items()
            if n not in withdrawn and 0 <= now - v[0] <= KEEP_DAYS * DAY and (allowed is None or allowed(n))}


def bounded(previous, chosen, essential, first):
    """Refuse the whole step rather than guess which part of it is wrong."""
    names = set(chosen)
    if not names: raise Refused("empty list")
    if len(names) > MAX_NAMES: raise Refused(f"{len(names)} names")
    if cut := cuts(names, essential): raise Refused("would cut " + " ".join(cut[:5]))
    new = len(names - previous)
    if new > (MAX_FIRST if first else MAX_NEW): raise Refused(f"{new} new names in one step")
    return names


def package(names, dates, sequence, now, key_file, public_pem, credits, environment):
    body = "".join(n + "\n" for n in sorted(names)).encode("ascii")
    message = canonical(sequence, now + LIFE_MS, body)
    files = {BODY: body, MANIFEST: message + sign(message, key_file, environment).hex().encode() + b"\n", CREDITS: credits,
             DATES: "".join(f"{n}\t{dates[n][0]}\t{dates[n][1]}\n" for n in sorted(names)).encode()}
    if verified(files, public_pem) != (sequence, now + LIFE_MS, set(names)): raise Refused("own signature")
    return files


def step(hosted, found, allowed, withdrawn, essential, now, key_file, public_pem, credits, environment, first=False):
    """(files or None, report). A refused choice re-signs yesterday's names, so that a bad day never ends the protection."""
    if hosted is None:
        if not first: raise Refused("no list online")
        sequence, expires, previous, dates = 0, 0, set(), {}
    else:
        if first: raise Refused("a list is already online")
        sequence, expires, previous = verified(hosted, public_pem); dates = read_dates(hosted.get(DATES, b""), previous)
    chosen = choose(previous, dates, found, allowed, withdrawn, now)
    report = {"en ligne": len(previous), "génération": sequence}
    try:
        names = bounded(previous, chosen, essential, first)
    except Refused as refusal:
        # Never keep a withdrawn or essential name, even on a bad day.
        report["refus"] = str(refusal)
        chosen = {n: dates.get(n, (now, "phishdestroy")) for n in previous if n not in withdrawn}
        names = set(chosen)
        if not names or cuts(names, essential): raise
    report.update({"ajouts": len(names - previous), "retraits": len(previous - names), "noms": len(names)})
    if names == previous and expires - now > RENEW_BELOW_MS:
        return None, dict(report, état="RIEN À CHANGER")
    return package(names, chosen, sequence + 1, now, key_file, public_pem, credits, environment), dict(report, état="À PUBLIER", génération=sequence + 1)
