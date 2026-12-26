"""The automatic advertising list. What it contains was tried on real sites the same day; here it is bounded and signed."""
import re

import threats as t

FAMILY = ("pepouze.advertising-feed.v1", "adaway")
FORMAT = "pepouz:ads:scope:v1"
BODY, MANIFEST, MANDATE = "pubs.txt", "pubs-manifeste.txt", "pubs-mandat.txt"
SECRET = "PEPOUZ_ADS_DELEGATE_PASSPHRASE"
LIFE_MS, RENEW_BELOW_MS = 28 * t.DAY, 20 * t.DAY     # the phone refuses more than thirty days
MAX_RULES, MIN_RULES, MAX_NEW = 20000, 3000, 150     # the phone allows 30000 rules and 300 new ones a day
MAX_GONE = 0.2                                       # and the loss of a third of them


def rules(text):
    """Our scoped format, strictly."""
    lines = text.splitlines(); found = set(lines[1:])
    if not lines or not text.endswith("\n") or len(found) != len(lines) - 1 or any(l[:2] not in ("e:", "s:") or t.lists.clean(l[2:]) != l[2:] or "_" in l for l in found): raise t.Refused("advertising format")
    return found


def body(found): return "".join(l + "\n" for l in [FORMAT, *sorted(found)]).encode("ascii")


def mandate(wire, now, public_der_sha256):
    """The root's open mandate: (first, last generation, end). Its signature is checked by every phone; a wrong copy only delays."""
    f = wire.decode("ascii").split("\n")
    if len(f) != 13 or f[0] != "pepouze.feed-delegation.v3" or tuple(f[1:3]) != FAMILY or f[7] != public_der_sha256 or f[8] != "0" * 64: raise t.Refused("open mandate")
    first, last, start, end = int(f[9]), int(f[10]), int(f[5]), int(f[6])
    if not start <= now < end: raise t.Refused("open mandate is not in force")
    return first, last, end


def bounded(previous, chosen, essential):
    suffix, exact = {r[2:] for r in chosen if r[0] == "s"}, {r[2:] for r in chosen if r[0] == "e"}
    if not MIN_RULES <= len(chosen) <= MAX_RULES: raise t.Refused(f"{len(chosen)} advertising rules")
    if cut := t.cuts(suffix, essential) + sorted(exact & essential): raise t.Refused("would cut " + " ".join(cut[:5]))
    if (new := len(chosen - previous)) > MAX_NEW: raise t.Refused(f"{new} new advertising rules in one step")
    if (gone := len(previous - chosen)) > MAX_GONE * len(previous): raise t.Refused(f"{gone} advertising rules lost in one step")
    return chosen


def step(hosted, former, proposal, essential, now, key_file, public_pem, open_mandate, environment):
    """(files or None, report). former: the list the root signed word for word, start of the automatic one.
    proposal is None when no trial is recent, "" when it broke a site: yesterday's list is then kept and, when needed, signed again."""
    first, last, end = open_mandate
    if hosted is None: sequence, expires, previous = first - 1, 0, rules(former)
    else:
        sequence, expires = t.authentic(hosted[BODY], hosted[MANIFEST], public_pem, FAMILY); previous = rules(hosted[BODY].decode("ascii"))
    report = {"en ligne": len(previous), "génération": sequence}; chosen = previous
    if proposal is None: report["attente"] = "aucun essai récent"      # GitHub skips a night now and then: no alarm for that
    elif not proposal: report["refus"] = "l'essai du jour a cassé un site"
    else:
        try: chosen = bounded(previous, rules(proposal), essential)
        except t.Refused as refusal: report["refus"] = str(refusal)
    report.update({"ajouts": len(chosen - previous), "retraits": len(previous - chosen), "règles": len(chosen)})
    if chosen == previous and expires - now > RENEW_BELOW_MS: return None, dict(report, état="RIEN À CHANGER")
    if sequence >= last: raise t.Refused("open mandate exhausted")
    data = body(chosen); until = min(now + LIFE_MS, end); message = t.canonical(sequence + 1, until, data, FAMILY)
    files = {BODY: data, MANIFEST: message + t.sign(message, key_file, environment, SECRET).hex().encode() + b"\n"}
    if t.authentic(data, files[MANIFEST], public_pem, FAMILY) != (sequence + 1, until): raise t.Refused("own advertising signature")
    return files, dict(report, état="À PUBLIER", génération=sequence + 1)
