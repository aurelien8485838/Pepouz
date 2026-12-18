#!/usr/bin/env python3
"""Offline, candidate-blind evaluation of a discovery worklist; never admission."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import quality as q

MAX_WORKLIST = 8*1024*1024
MAX_CORPUS = 32*1024*1024
SOURCE_LINEAGES = {"adguard-composite","adguard-dns","adguard-mobile","adaway","tranco",
                   "cert-polska","cert-polska-warning-list","ut1-malware","ut1-lineage-unresolved","urlhaus-online","urlhaus-derived-lineage-unresolved"}
FIELDS = {"domain","family","scope","source_ids","lineage_groups","signals","priority",
          "category_hint","status","operational_approval"}

def names(raw, family):
    if len(raw)>MAX_WORKLIST or not raw.endswith(b"\n") and raw:
        raise ValueError("worklist format")
    seen=set(); selected=set()
    lines=raw.splitlines()
    if len(lines)>6000: raise ValueError("worklist limit")
    for line in lines:
        if len(line)>2048: raise ValueError("worklist row bound")
        row=json.loads(line)
        if not isinstance(row,dict) or set(row)!=FIELDS or row["family"] not in q.LIMITS:
            raise ValueError("worklist schema")
        if row["operational_approval"] is not False:
            raise ValueError("worklist admission marker")
        name=q.c.domain(row["domain"])
        key=(row["family"],name)
        if key in seen: raise ValueError("duplicate worklist row")
        seen.add(key)
        if row["scope"]=="url-observation-only" and row["status"]=="OBSERVATION_ONLY":
            if row["family"]!="advertising": raise ValueError("URL scope family")
            continue
        if row["scope"]!="exact-review-only" or row["status"]!="REVIEW_ONLY":
            raise ValueError("worklist scope")
        if row["family"]==family: selected.add(name)
    return selected

def evaluate(worklist,family,validation,development,psl,pin,at,*,independence_attested=False,representativeness_attested=False):
    if family not in q.LIMITS or type(independence_attested) is not bool or type(representativeness_attested) is not bool:
        raise ValueError("evaluation policy")
    selected=names(worklist,family)
    namespace=q.S.load(psl,pin,conservative=False)
    val=q.rows(validation,family,at,namespace); dev=q.rows(development,family,at,namespace)
    overlap,repeats=q.provenance_conflicts(val,dev)
    upstream_overlap=sum(x["source_group"] in SOURCE_LINEAGES for x in val)
    independent=independence_attested and not upstream_overlap and not any(overlap.values()) and not any(repeats.values())
    freshness=q.freshness(val,at)
    current=not any(x["stale"] or x["unknown_interval"] for x in freshness.values())
    counts={"tp":0,"fp":0,"tn":0,"fn":0}
    critical=0
    for row in val:
        hit=row["domain"] in selected
        positive=row["label"]=="positive"
        counts["tp" if hit and positive else "fp" if hit else "fn" if positive else "tn"]+=1
        if hit and not positive and row["critical"]=="1": critical+=1
    tp,fp,tn,fn=(counts[k] for k in ("tp","fp","tn","fn"))
    measurements={}
    for metric,k,n,threshold,upper in (("precision",tp,tp+fp,q.LIMITS[family][0],False),
            ("fpr",fp,fp+tn,q.LIMITS[family][1],True),("recall",tp,tp+fn,q.LIMITS[family][2],False)):
        if independent:
            measurements[metric]=q.metric(k,n,threshold,upper)
        else:
            measurements[metric]={"numerator":k,"denominator":n,"estimate":k/n if n else None,
                                 "bound95":None,"passed":False}
    return {"schema":"pepouz-heuristic-holdout-v1","family":family,
            "worklist_sha256":hashlib.sha256(worklist).hexdigest(),
            "validation_sha256":hashlib.sha256(validation).hexdigest(),
            "development_sha256":hashlib.sha256(development).hexdigest(),
            "psl_sha256":pin,"exact_selected":len(selected),"confusion":counts,
            "known_upstream_validation_rows":upstream_overlap,"provenance_overlap":overlap,
            "provenance_repeats":repeats,"independence_declared_and_structurally_consistent":independent,
            "representativeness_attested":representativeness_attested,"current_positive_labels":current,
            "critical_false_positives":critical,"measurements":measurements,
            "sample_plan":q.sample_plan(family,counts),
            "statistical_review_candidate":independent and representativeness_attested and current and not critical
                and all(x["passed"] for x in measurements.values()),
            "independence_verified_as_fact":False,"operational_approval":False,
            "publication_authorized":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--family",choices=tuple(q.LIMITS),required=True)
    for k in ("worklist","validation","development","psl"):
        p.add_argument("--"+k,type=Path,required=True)
        p.add_argument("--"+k+"-sha256",required=True)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--independence-attested",action="store_true")
    p.add_argument("--representativeness-attested",action="store_true")
    a=p.parse_args()
    try:
        report=evaluate(q.checked(a.worklist,a.worklist_sha256,MAX_WORKLIST),a.family,
            q.checked(a.validation,a.validation_sha256,MAX_CORPUS),q.checked(a.development,a.development_sha256,MAX_CORPUS),
            a.psl,a.psl_sha256,q.r.now_stamp(),
            independence_attested=a.independence_attested,representativeness_attested=a.representativeness_attested)
        with a.report.open("x",encoding="utf-8") as f: json.dump(report,f,indent=2,sort_keys=True);f.write("\n")
        return 0 if report["statistical_review_candidate"] else 1
    except (ValueError,OSError,TypeError):
        print("Heuristic evaluation refused; no admission.")
        return 2

if __name__=="__main__": raise SystemExit(main())
