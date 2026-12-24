#!/usr/bin/env python3
"""Candidate-level research lifecycle; no trust promotion, signing or publication.

Public CI can calculate current aggregates only. Persistent history is explicitly
local, outside Git, and contains only laboratory domain observations.
"""
from collections import Counter
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

import confidence as c

SCHEMA="pepouz-heuristic-lifecycle-v1"
MAX_ROWS=800_000
RETENTION_SECONDS=30*24*3600
# Conservative integrity alarm, not a statistical discovery threshold.
# A major shrink must never erase the chronological observation baseline.
COLLAPSE_MIN_LOSS=1000
class PopulationCollapse(ValueError):
    pass
SOURCE_IDS={"adguard-dns","adguard-mobile","cert-polska","ut1-malware","urlhaus-online"}
SOURCE_GROUPS={"adguard-dns":"adguard-composite","adguard-mobile":"adguard-composite",
               "cert-polska":"cert-polska-warning-list","ut1-malware":"ut1-lineage-unresolved",
               "urlhaus-online":"urlhaus-derived-lineage-unresolved"}
HINTS={"ads-or-tracker":c.HOURS["ad-network"],"phishing-warning":c.HOURS["phishing"],
       "malware-list":c.HOURS["malware"],"phishing-warning-and-malware-list":min(c.HOURS["phishing"],c.HOURS["malware"])}
FIELDS={"domain","family","scope","source_ids","lineage_groups","signals","priority","category_hint","status","operational_approval"}
HEX=re.compile(r"[0-9a-f]{64}")
SIGNALS={"long_label","digit_heavy","many_labels","idn_encoding","many_hyphens","category_vocabulary",
         "multiple_observed_names_same_registrable_domain","multiple_source_reports_not_independent"}

def stamp(value):
    t=dt.datetime.fromisoformat(value)
    if t.tzinfo is None or t.utcoffset()!=dt.timedelta(0):raise ValueError("UTC required")
    seconds=int(t.timestamp())
    if not 0<=seconds<2**40:raise ValueError("timestamp")
    return seconds

def declared_urlhaus_clock(raw):
    """Only explicit UTC publication header; never infer a per-domain label date."""
    lines=raw.split(b"\n",32)[:32]
    headers=[]
    for line in lines:
        if not line.startswith(b"!"):break
        if line.startswith(b"! Updated:"):
            headers.append(line.rstrip(b"\r"))
    if not headers:return {"state":"UNKNOWN","published_utc":None}
    if len(headers)!=1:return {"state":"INVALID","published_utc":None}
    m=re.fullmatch(rb"! Updated: (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)",headers[0])
    if not m:return {"state":"INVALID","published_utc":None}
    try:
        value=m[1].decode("ascii");stamp(value)
        return {"state":"DECLARED","published_utc":value}
    except (ValueError,OverflowError):return {"state":"INVALID","published_utc":None}

def validate_sources(sources):
    if not isinstance(sources,dict) or not set(sources)<=SOURCE_IDS:raise ValueError("source map")
    for x in sources.values():
        if not isinstance(x,dict) or set(x)!={"sha256","clock"} or not isinstance(x["sha256"],str) or not HEX.fullmatch(x["sha256"]):
            raise ValueError("source fingerprint")
        clock=x["clock"]
        if not isinstance(clock,dict) or set(clock)!={"state","published_utc"} or clock["state"] not in ("UNKNOWN","INVALID","DECLARED"):
            raise ValueError("clock")
        if clock["state"]=="DECLARED":stamp(clock["published_utc"])
        elif clock["published_utc"] is not None:raise ValueError("clock")
    return sources

def validate_row(row,sources):
    if not isinstance(row,dict) or set(row)!=FIELDS or row["operational_approval"] is not False:
        raise ValueError("candidate schema")
    name=c.domain(row["domain"])
    if name!=row["domain"]:raise ValueError("canonical domain")
    family=row["family"]; scope=row["scope"]; hint=row["category_hint"]
    src=row["source_ids"]
    if not isinstance(src,list) or not src or len(src)>2 or len(set(src))!=len(src) or not set(src)<=sources.keys():
        raise ValueError("candidate source")
    if row["lineage_groups"]!=sorted({SOURCE_GROUPS[x] for x in src}):raise ValueError("lineage")
    if family=="advertising":
        if not set(src)<={"adguard-dns","adguard-mobile"} or hint!="ads-or-tracker":raise ValueError("ads hint")
    elif family=="security":
        if scope!="exact-review-only" or set(src)&{"adguard-dns","adguard-mobile"}:raise ValueError("security source")
        if len(set(src)&{"ut1-malware","urlhaus-online"})>1:raise ValueError("malware source ambiguity")
        expected="phishing-warning-and-malware-list" if len(src)==2 else "phishing-warning" if "cert-polska" in src else "malware-list"
        if hint!=expected:raise ValueError("security hint")
    else:raise ValueError("family")
    if (scope,row["status"]) not in (("exact-review-only","REVIEW_ONLY"),("url-observation-only","OBSERVATION_ONLY")):raise ValueError("scope")
    signals=row["signals"]
    if not isinstance(signals,list) or len(signals)!=len(set(signals)) or not set(signals)<=SIGNALS:raise ValueError("signals")
    if type(row["priority"]) is not int or not 1<=row["priority"]<=9:raise ValueError("priority")
    return name,family,scope

def evaluate(row,sources,now,*,fingerprint=True):
    name,family,scope=validate_row(row,sources)
    hint=row["category_hint"]
    ttl=HINTS[hint]*3600
    clocks=Counter()
    for sid in row["source_ids"]:
        clock=sources[sid]["clock"]
        if clock["state"]!="DECLARED":clocks[clock["state"]]+=1;continue
        age=now-stamp(clock["published_utc"])
        clocks["FUTURE" if age<0 else "EXPIRED" if age>=ttl else "DECLARED_RECENT"]+=1
    # Even a recent publication timestamp is not an attested label age,
    # rights review, or evidence of source independence.
    if scope=="url-observation-only":state="OBSERVATION_ONLY"
    elif clocks["INVALID"] or clocks["FUTURE"]:state="SOURCE_CLOCK_REFUSED"
    elif clocks["EXPIRED"]:state="SOURCE_CLOCK_EXPIRED"
    elif clocks["UNKNOWN"]:state="SOURCE_TIME_UNVERIFIED"
    else:state="RECENT_PUBLICATION_REVIEW_ONLY"
    max_confidence="C0" if state in ("OBSERVATION_ONLY","SOURCE_CLOCK_REFUSED","SOURCE_CLOCK_EXPIRED") else "C1"
    evidence=None
    if fingerprint:
        semantic=json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        # A change in the source snapshot OR in a row changes this digest.
        # Neither an unchanged digest nor a new one supplies independence.
        evidence=hashlib.sha256(semantic+b"\n"+b"\n".join(sources[s]["sha256"].encode("ascii") for s in sorted(row["source_ids"]))).hexdigest()
    return {"key":(name,family,scope),"hint":hint,"state":state,"clocks":dict(clocks),
            "confidence_ceiling":max_confidence,"lineages":len(row["lineage_groups"]),"evidence":evidence,"ttl":ttl}

def summarize(rows,sources,at):
    validate_sources(sources);now=stamp(at)
    groups=Counter();levels=Counter();clocks=Counter();lineages=Counter()
    seen=set()
    for row in rows:
        x=evaluate(row,sources,now,fingerprint=False)
        if x["key"] in seen or len(seen)>=MAX_ROWS:raise ValueError("population duplicate or limit")
        seen.add(x["key"])
        groups[x["state"]]+=1;levels[x["confidence_ceiling"]]+=1;clocks.update(x["clocks"]);lineages[str(x["lineages"])]+=1
    return {"schema":SCHEMA,"population":len(seen),"states":dict(sorted(groups.items())),
            "confidence_ceilings":dict(sorted(levels.items())),"source_clock_references":dict(sorted(clocks.items())),
            "lineage_counts":dict(sorted(lineages.items())),"independence_attested":False,
            "individual_label_age_attested":False,"candidate_ready":0,"operational_approval":False,
            "publication_authorized":False,"signing_performed":False}

DDL="""
CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY CHECK(id=1), last_slot INTEGER NOT NULL, last_second INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS candidates (
 domain TEXT NOT NULL, family TEXT NOT NULL, scope TEXT NOT NULL, hint TEXT NOT NULL,
 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, last_slot INTEGER NOT NULL,
 consecutive INTEGER NOT NULL, appearances INTEGER NOT NULL, evidence TEXT NOT NULL,
 evidence_changed INTEGER NOT NULL, ttl INTEGER NOT NULL, present INTEGER NOT NULL,
 state TEXT NOT NULL, PRIMARY KEY(domain,family,scope));
"""

def open_private(path):
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):raise ValueError("persistent history local only")
    p=Path(path).absolute();parent=p.parent.resolve(strict=True)
    if any((x/".git").exists() for x in (parent,*parent.parents)):raise ValueError("outside Git only")
    p=parent/p.name
    if not p.exists():
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600);os.close(fd)
    info=p.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or (os.name=="posix" and (info.st_mode&0o077 or info.st_uid!=os.getuid())):
        raise ValueError("private regular file required")
    db=sqlite3.connect(p,isolation_level=None)
    try:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.executescript(DDL)
        return db
    except BaseException:db.close();raise

def update(db,rows,sources,at,*,complete):
    """Atomic complete-cycle update; absence is not a benign verdict.
    The review rotation must not be used as input: caller supplies full pools.
    """
    if complete is not True:raise ValueError("complete acquisition required")
    validate_sources(sources);now=stamp(at);slot=now//21600
    for sid,source in sources.items():
        clock=source["clock"]
        if clock["state"]=="INVALID":raise ValueError("invalid source clock")
        if clock["state"]=="DECLARED":
            ttl=(c.HOURS["ad-network"] if sid.startswith("adguard-") else c.HOURS["malware"])*3600
            if not 0<=now-stamp(clock["published_utc"])<ttl:raise ValueError("stale or future source clock")
    result=Counter()
    db.execute("BEGIN IMMEDIATE")
    try:
        old=db.execute("SELECT last_slot,last_second FROM meta WHERE id=1").fetchone()
        if old is not None and (slot<=old[0] or now<=old[1]):raise ValueError("replay or non-increasing slot")
        previous_counts=dict(((family,scope),n) for family,scope,n in
            db.execute("SELECT family,scope,count(*) FROM candidates WHERE present=1 GROUP BY family,scope"))
        current_counts=Counter()
        # Absent rows expire from memory after fixed retention; never return
        # them to a present state based on stale evidence alone.
        db.execute("DELETE FROM candidates WHERE last_seen<=?",(now-RETENTION_SECONDS,))
        db.execute("CREATE TEMP TABLE current (domain TEXT,family TEXT,scope TEXT,PRIMARY KEY(domain,family,scope)) WITHOUT ROWID")
        n=0
        for row in rows:
            x=evaluate(row,sources,now);key=x["key"];n+=1
            current_counts[key[1:]]+=1
            if n>MAX_ROWS:raise ValueError("population limit")
            db.execute("INSERT INTO current VALUES (?,?,?)",key)
            before=db.execute("SELECT first_seen,last_seen,last_slot,consecutive,appearances,evidence,evidence_changed,present,ttl FROM candidates WHERE domain=? AND family=? AND scope=?",key).fetchone()
            if before is None:
                first=now;consecutive=appearances=1;changed=0;result["new"]+=1
            else:
                first,last,last_slot,streak,appearances,prior,changed,present,prior_ttl=before
                continuous=present==1 and last_slot==slot-1 and now-last<prior_ttl
                consecutive=streak+1 if continuous else 1
                appearances+=1
                changed+=int(prior!=x["evidence"])
                result["continued" if continuous else "reappeared_or_gap"]+=1
                result["source_snapshot_or_row_changed" if prior!=x["evidence"] else "identical_source_snapshot_and_row"]+=1
            db.execute("""INSERT OR REPLACE INTO candidates VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (*key,x["hint"],first,now,slot,consecutive,appearances,x["evidence"],changed,x["ttl"],1,x["state"]))
        # Also catches syntactically valid but truncated upstream snapshots.
        # Compare cohorts separately; a Security increase cannot mask an Ads loss.
        for cohort,previous in previous_counts.items():
            current=current_counts[cohort]
            if previous-current>=COLLAPSE_MIN_LOSS and current*2<=previous:
                raise PopulationCollapse("research population collapse; last history retained")
        result["withdrawn_from_observed_population"]=db.execute("""UPDATE candidates SET present=0,state='ABSENT_REVIEW_ONLY'
            WHERE present=1 AND NOT EXISTS (SELECT 1 FROM current c WHERE c.domain=candidates.domain AND c.family=candidates.family AND c.scope=candidates.scope)""").rowcount
        total=db.execute("SELECT count(*) FROM candidates").fetchone()[0]
        if total>MAX_ROWS:raise ValueError("history capacity")
        db.execute("DROP TABLE current")
        db.execute("INSERT OR REPLACE INTO meta VALUES (1,?,?)",(slot,now))
        db.commit()
    except BaseException:
        db.rollback();raise
    return {"schema":SCHEMA,"status":"PRIVATE_HISTORY_UPDATED","slot":slot,"population":n,
            "tracked":total,"transitions":dict(sorted(result.items())),"withdrawal_is_benign_verdict":False,
            "independence_attested":False,"operational_approval":False,"publication_authorized":False,"signing_performed":False}


def status(db,at):
    """Report only aggregates; expiration is observation-age, not label age."""
    now=stamp(at)
    last=db.execute("SELECT last_second FROM meta WHERE id=1").fetchone()
    if last and now<last[0]:raise ValueError("clock rollback")
    row=db.execute("""SELECT count(*),
      coalesce(sum(CASE WHEN present=1 AND ?-last_seen<ttl THEN 1 ELSE 0 END),0),
      coalesce(sum(CASE WHEN present=1 AND ?-last_seen>=ttl THEN 1 ELSE 0 END),0),
      coalesce(sum(CASE WHEN present=0 THEN 1 ELSE 0 END),0)
      FROM candidates""",(now,now)).fetchone()
    return {"schema":SCHEMA,"status":"PRIVATE_HISTORY_STATUS","tracked":row[0],"observed_not_expired":row[1],
            "observation_expired":row[2],"absent":row[3],"label_validity_attested":False,
            "candidate_ready":0,"operational_approval":False,"publication_authorized":False}

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",type=Path,required=True)
    p.add_argument("--status",action="store_true",required=True)
    a=p.parse_args()
    db=None
    try:
        if not a.db.exists():raise ValueError("no history")
        db=open_private(a.db)
        print(json.dumps(status(db,dt.datetime.now(dt.timezone.utc).isoformat()),sort_keys=True))
        return 0
    except (ValueError,OSError,sqlite3.Error,TypeError):
        print("Private history refused.");return 2
    finally:
        if db is not None:db.close()

if __name__=="__main__":raise SystemExit(main())
