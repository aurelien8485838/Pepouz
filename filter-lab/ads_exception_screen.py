"""Research-only conservative exception screening; never grants admission."""
import re
from easylist_inventory import RULE, LABEL, MAX_BYTES

ANCHOR = re.compile(r"^@@\|\|([a-z0-9.-]+)(?=[^a-z0-9.-]|$)", re.ASCII | re.IGNORECASE)

def hosts(data):
    if len(data)>MAX_BYTES:
        raise ValueError("input too large")
    result=set()
    for line in data.decode("utf-8-sig").splitlines():
        m=RULE.fullmatch(line)
        if not m:
            continue
        name=m[1]
        labels=name.split(".")
        if len(name)<=253 and len(labels)>=2 and re.search("[a-z]",labels[-1]) and all(LABEL.fullmatch(x) for x in labels):
            result.add(name)
    return result

def exceptions(data):
    if len(data)>MAX_BYTES:
        raise ValueError("input too large")
    result=set()
    unresolved=0
    for line in data.decode("utf-8-sig").splitlines():
        if not line.startswith("@@"):
            continue
        m=ANCHOR.match(line)
        if m and "." in m[1] and not m[1].endswith("."):
            result.add(m[1].lower())
        else:
            unresolved+=1
    return result, unresolved

def ancestors(name):
    parts=name.split(".")
    return {".".join(parts[i:]) for i in range(len(parts))}

def screen(left, right, allowlists):
    if not allowlists:
        raise ValueError("exception sources required")
    candidates=hosts(left)&hosts(right)
    allowed=set()
    unresolved=0
    for data in allowlists:
        names,n=exceptions(data)
        allowed.update(names)
        unresolved+=n
    ancestor_index=set()
    for name in allowed:
        ancestor_index.update(ancestors(name))
    conflicts={name for name in candidates if name in ancestor_index or ancestors(name)&allowed}
    return dict(candidates=len(candidates),exception_hosts=len(allowed),
                conflicts=len(conflicts),remaining_for_review=len(candidates-conflicts),
                unresolved_exception_rows=unresolved, qualified=False,admissible=False,
                limitations="Partial anchored-host screen only. Context, wildcards, nonanchored rules, scope, rights and provenance require review.")
