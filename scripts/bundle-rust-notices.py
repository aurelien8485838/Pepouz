#!/usr/bin/env python3
"""Bundle exact Cargo licence evidence, not legal approval or final-linkage proof."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

def bundle(root, lock, output):
    raw=lock.read_bytes()
    report=json.loads((root/"inventory.json").read_text(encoding="utf-8"))
    if report["schema"]!=1 or report["cargo_lock_sha256"]!=hashlib.sha256(raw).hexdigest():
        raise ValueError("licence inventory does not match Cargo.lock")
    locked={(p["name"],p["version"]):p["checksum"] for p in tomllib.loads(raw.decode())["package"] if "checksum" in p}
    seen=set()
    parts=[b"P E P O U Z - Third-party Rust licence evidence\nScope: reachable Android Cargo graphs, including build/dev dependencies; not final binary linkage.\nLegal approval is not implied. Original notices follow.\n"]
    for p in report["packages"]:
        name,version=p["name"],p["version"]
        key=(name,version)
        if key in seen or locked.get(key)!=p["lock_sha256"] or not re.fullmatch(r"[A-Za-z0-9_.+-]+",name+"-"+version):
            raise ValueError("invalid package identity")
        seen.add(key)
        if not p["resolved_targets"]:
            continue
        if p["evidence_status"]!="review_required":
            raise ValueError("unresolved licence evidence")
        folder=root/(name+"-"+version)
        records=list(p["files"])
        upstream=p.get("upstream_evidence",{})
        if upstream.get("status")=="documentary_match":
            records+= [f for f in upstream["files"] if not f["source_path"].endswith("Cargo.toml")]
        if not records:
            raise ValueError("missing notices")
        parts.append(("\n\n=== "+name+" "+version+" | "+str(p["license"])+" ===\n").encode())
        for f in records:
            filename=f["evidence_file"]
            if not re.fullmatch(r"(?:upstream/)?[0-9]{4}\.txt",filename):
                raise ValueError("invalid evidence filename")
            path=folder/filename
            if path.is_symlink() or not path.is_file() or not 0<f["bytes"]<=2097152:
                raise ValueError("invalid evidence file")
            data=path.read_bytes()
            if len(data)!=f["bytes"] or hashlib.sha256(data).hexdigest()!=f["sha256"]:
                raise ValueError("licence evidence digest mismatch")
            data.decode("utf-8")
            parts.extend([("\n--- "+f.get("archive_path",f.get("source_path",""))+" ---\n").encode(),data,b"\n"])
    if seen!=set(locked):
        raise ValueError("incomplete lock inventory")
    result=b"".join(parts)
    if len(result)>2097152:
        raise ValueError("notice exceeds UI budget")
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("xb") as stream:
        stream.write(result)

if __name__=="__main__":
    bundle(*(Path(x) for x in sys.argv[1:]))
