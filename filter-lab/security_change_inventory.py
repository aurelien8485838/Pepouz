"""Research inventory of upstream change receipts; never imports domains."""
import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path

MAX_BYTES=4*1024*1024
FIELDS={"date","period_start","period_end","complete","primary_added","primary_removed","primary_count","community_added","community_removed","community_count"}

def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError("duplicate key")
        out[k]=v
    return out

def timestamp(value):
    if not isinstance(value,str): raise ValueError("invalid timestamp")
    x=datetime.fromisoformat(value.replace("Z","+00:00"))
    if x.tzinfo is None: raise ValueError("timezone required")
    return x

def inventory(data):
    if len(data)>MAX_BYTES: raise ValueError("input too large")
    x=json.loads(data,object_pairs_hook=unique)
    if not isinstance(x,dict) or set(x)!=FIELDS or type(x["complete"]) is not bool: raise ValueError("invalid schema")
    start,end=timestamp(x["period_start"]),timestamp(x["period_end"])
    if end<start or start.date().isoformat()!=x["date"]: raise ValueError("invalid period")
    counts={}
    for family in ("primary","community"):
        n=x[family+"_count"]
        if type(n) is not int or n<0: raise ValueError("invalid count")
        counts[family+"_count"]=n
        for action in ("added","removed"):
            k=family+"_"+action
            if not isinstance(x[k],list): raise ValueError("invalid changes")
            counts[k]=len(x[k])
    return dict(schema="pepouz.security.change-inventory.v1",sha256=hashlib.sha256(data).hexdigest(),
                date=x["date"],period_start=x["period_start"],period_end=x["period_end"],
                complete=x["complete"],counts=counts,qualified=False,admissible=False,
                limitations="Provider-declared counts only; no domain evidence, rights or freshness attested.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("--sha256",required=True)
    a=p.parse_args()
    with a.source.open("rb") as f: data=f.read(MAX_BYTES+1)
    if hashlib.sha256(data).hexdigest()!=a.sha256: p.error("digest mismatch")
    print(json.dumps(inventory(data),sort_keys=True))

if __name__=="__main__": main()
