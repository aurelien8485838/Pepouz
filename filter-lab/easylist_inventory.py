"""Conservative EasyList syntax inventory, not DNS eligibility or admission."""
import argparse
import hashlib
import json
import re
from pathlib import Path

RULE = re.compile(r"\|\|([a-z0-9.-]+)\^", re.ASCII)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
MAX_BYTES = 4 * 1024 * 1024

def inventory(data):
    if len(data)>MAX_BYTES:
        raise ValueError("input too large")
    names=set()
    counts=dict(lines=0,comments_or_blank=0,unsupported=0,invalid_host=0,accepted_syntax=0,duplicates=0)
    for line in data.decode("utf-8-sig",errors="strict").splitlines():
        counts["lines"]+=1
        if not line.strip() or line.startswith("!"):
            counts["comments_or_blank"]+=1
            continue
        m=RULE.fullmatch(line)
        if not m:
            counts["unsupported"]+=1
            continue
        host=m[1]
        labels=host.split(".")
        if len(host)>253 or len(labels)<2 or not re.search("[a-z]",labels[-1]) or not all(LABEL.fullmatch(x) for x in labels):
            counts["invalid_host"]+=1
            continue
        counts["accepted_syntax"]+=1
        if host in names: counts["duplicates"]+=1
        names.add(host)
    return dict(schema="pepouz.easylist.syntax.v1",sha256=hashlib.sha256(data).hexdigest(),
                counts=counts,unique_hosts=len(names),qualified=False,admissible=False,
                limitations="Syntax only; exceptions, PSL, shared services, rights, provenance and DNS scope not qualified.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("--sha256",required=True)
    a=p.parse_args()
    with a.source.open("rb") as f: data=f.read(MAX_BYTES+1)
    if hashlib.sha256(data).hexdigest()!=a.sha256: p.error("digest mismatch")
    print(json.dumps(inventory(data),sort_keys=True))

if __name__=="__main__": main()
