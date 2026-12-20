"""Private, restartable handoff of a signed unchanged-feed renewal.

The result is a local ZIP, not a deployment. Independent authenticated inputs
and the immutable reservation are required again when reopening the package.
No hosting credentials, root private key, or network access are supported.
"""
import os
from pathlib import Path
import tempfile
import zipfile

import renewal_authorization as renewal
import sequence_journal as sequence_store
import renewal_cycle as cycle
import trust_policy as trust

RECEIPT = "qualification.json"
RECEIPT_LIMIT = 16384
ARCHIVE_LIMIT = sum(cycle.LIMITS.values()) + RECEIPT_LIMIT + 8192


def _preflight(previous, pins, inputs):
    if cycle._inventory(previous) != pins:
        raise ValueError("independent snapshot pins required")
    # Reject unexpected predecessor before reserving or requesting a key.
    families = [f for f in renewal.WINDOW if all(previous.get("signed-"+f+"-"+suffix) == inputs.get(field)
        for suffix,field in (("manifest.txt","predecessor"),("domains.txt","body"),
                             ("ATTRIBUTION.txt","attribution")))]
    if len(families) != 1:
        raise ValueError("predecessor does not identify one hosted family")
    return families[0]


def _clock(clock_ms, initial):
    if not callable(clock_ms) or not trust.number(initial):
        raise ValueError("trusted renewal clock required")
    latest = initial
    def read():
        nonlocal latest
        current = clock_ms()
        if not trust.number(current) or current < latest:
            raise ValueError("renewal clock moved backwards or invalid")
        latest = current
        return current
    return read


def _read_archive(path, names):
    # No extraction. Only the exact public static files plus a bounded receipt.
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= ARCHIVE_LIMIT:
        raise ValueError("invalid private renewal archive")
    with zipfile.ZipFile(path, "r") as z:
        entries = z.infolist()
        limits = {n:cycle.LIMITS[n] for n in names}
        limits[RECEIPT] = RECEIPT_LIMIT
        if len(entries) != len(limits) or {i.filename for i in entries} != set(limits):
            raise ValueError("unexpected renewal archive entries")
        for i in entries:
            if (i.compress_type != zipfile.ZIP_STORED or i.flag_bits & 1
                    or not 0 < i.file_size <= limits[i.filename]
                    or i.compress_size != i.file_size):
                raise ValueError("invalid renewal archive entry")
        return {i.filename:z.read(i) for i in entries}


def _receipt(plan, stage):
    return {"schema":"pepouz.filterlab.renewal-package.v1",
            "plan":plan,"stage":stage,"publication_authorized":False,
            "operational_approval":False}


def _check_archive(path, journal, plan, previous, pins, inputs, clock):
    data = _read_archive(path, previous)
    manifest = data["signed-"+plan["family"]+"-manifest.txt"]
    updated, stage = renewal.stage_snapshot(journal, plan, manifest, previous, pins,
                                             **dict(inputs, now_ms=clock()))
    if data.pop(RECEIPT) != trust.canonical(_receipt(plan, stage)) or data != updated:
        raise ValueError("renewal archive differs from verified snapshot")
    if clock() >= int(inputs["predecessor"].split(b"\n")[3]):
        raise ValueError("predecessor expired during archive verification")
    return _receipt(plan, stage)


def stage(journal, output, previous_files, previous_pins, key_supplier, *, clock_ms, **inputs):
    """Create or safely reopen a private archive; never replace an existing file.

    A retry after crash re-verifies the existing archive without key access.
    The destination directory and dedicated journal are operator-controlled.
    Both previous snapshot and authorization pins are independently supplied.
    """
    if journal.in_transaction:
        raise ValueError("dedicated private renewal journal required")
    try:
        sequence_store.schema(journal)
    except ValueError as exc:
        raise ValueError("dedicated private renewal journal required") from exc
    output = Path(output)
    if output.suffix != ".zip" or not output.parent.is_dir():
        raise ValueError("private ZIP destination required")
    previous, pins = dict(previous_files), dict(previous_pins)
    inputs = dict(inputs, family_keys=dict(inputs["family_keys"]))
    family = _preflight(previous, pins, inputs)
    clock = _clock(clock_ms, inputs.get("now_ms"))
    plan = renewal.reserve(journal, **dict(inputs, now_ms=clock()))
    if plan["family"] != family:
        raise ValueError("authenticated family differs from hosted predecessor")
    if os.path.lexists(output):
        return _check_archive(output,journal,plan,previous,pins,inputs,clock)

    wire, _ = renewal.sign_reserved(journal, plan, key_supplier, clock_ms=clock, **inputs)
    updated, report = renewal.stage_snapshot(journal,plan,wire,previous,pins,
                                              **dict(inputs,now_ms=clock()))
    receipt = _receipt(plan, report)
    fd, temp = tempfile.mkstemp(prefix=".renewal-", suffix=".tmp", dir=output.parent)
    temporary = Path(temp)
    try:
        # Fixed ordered entries and no compression make the handoff deterministic.
        with os.fdopen(fd,"w+b") as stream:
            with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as archive:
                for name, content in sorted(dict(updated, **{RECEIPT:trust.canonical(receipt)}).items()):
                    entry = zipfile.ZipInfo(name)
                    entry.external_attr = 0o600 << 16
                    archive.writestr(entry, content)
            stream.flush()
            os.fsync(stream.fileno())
        _check_archive(temporary,journal,plan,previous,pins,inputs,clock)
        # Recheck predecessor validity immediately before publishing the local
        # handoff filename. A hard link is atomic and refuses an occupied name.
        if clock() >= int(inputs["predecessor"].split(b"\n")[3]):
            raise ValueError("predecessor expired before local handoff")
        os.link(temporary, output)
        if os.name != "nt":
            directory = os.open(output.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return receipt
    finally:
        temporary.unlink(missing_ok=True)


def load_request(review_dir, snapshot_dir, pins_path, pins_sha256, family):
    """Read bounded public inputs from local files and separately pinned record."""
    import json
    if family!="advertising":
        raise ValueError("Security renewal requires a freshly qualified candidate")
    def read(path, limit):
        path=Path(path)
        if path.is_symlink() or not path.is_file():
            raise ValueError("regular public input required")
        with path.open("rb") as stream:
            data=stream.read(limit+1)
        if not 0<len(data)<=limit:
            raise ValueError("public input size")
        return data
    raw=read(pins_path,RECEIPT_LIMIT)
    if not trust.hexhash(pins_sha256) or trust.digest(raw)!=pins_sha256:
        raise ValueError("independent record pin mismatch")
    pins=json.loads(raw)
    fields={"schema","root_sha256","policy_epoch","policy_sha256","authorization_sha256",
            "psl_sha256","family","accepted_sequence","snapshot_sha256"}
    if (type(pins) is not dict or set(pins)!=fields or pins["schema"]!="pepouz.filterlab.renewal-input.v1"
            or pins["family"]!=family or family not in renewal.WINDOW
            or not trust.number(pins["policy_epoch"],1) or not trust.number(pins["accepted_sequence"],1)
            or any(not trust.hexhash(pins[k]) for k in ("root_sha256","policy_sha256","authorization_sha256","psl_sha256"))):
        raise ValueError("invalid independent record")
    snapshot_pins=pins["snapshot_sha256"]
    if (type(snapshot_pins) is not dict or set(snapshot_pins) not in (cycle.ADS_ONLY,set(cycle.LIMITS))
            or any(not trust.hexhash(v) for v in snapshot_pins.values())):
        raise ValueError("independent snapshot inventory")
    review_dir,snapshot_dir=Path(review_dir),Path(snapshot_dir)
    # Strict inventory prevents a private key or unrelated file from entering a ZIP.
    if {p.name for p in snapshot_dir.iterdir()}!=set(snapshot_pins):
        raise ValueError("unexpected snapshot inventory")
    previous={n:read(snapshot_dir/n,cycle.LIMITS[n]) for n in snapshot_pins}
    if cycle._inventory(previous)!=snapshot_pins:
        raise ValueError("snapshot pin mismatch")
    prefix="signed-"+family
    if prefix+"-manifest.txt" not in previous:
        raise ValueError("selected family absent")
    psl=review_dir/"public_suffix_list.dat"
    # The actual PSL is revalidated by reserve()/stage_snapshot().
    if trust.digest(read(psl,4194304))!=pins["psl_sha256"]:
        raise ValueError("PSL pin mismatch")
    inputs=dict(policy_document=read(review_dir/"policy.json",65536),
        policy_signature=read(review_dir/"policy.sig",2048),
        root_key=read(review_dir/"root-public.pem",16384),root_pin=pins["root_sha256"],
        checkpoint=(pins["policy_epoch"],pins["policy_sha256"]),
        family_keys={f:read(review_dir/(f+"-public.pem"),16384) for f in renewal.WINDOW},
        authorization=read(review_dir/"authorization.json",8192),
        authorization_signature=read(review_dir/"authorization.sig",512),
        authorization_pin=pins["authorization_sha256"],predecessor=previous[prefix+"-manifest.txt"],
        predecessor_pin=snapshot_pins[prefix+"-manifest.txt"],accepted_sequence=pins["accepted_sequence"],
        body=previous[prefix+"-domains.txt"],attribution=previous[prefix+"-ATTRIBUTION.txt"],
        psl=psl,psl_hash=pins["psl_sha256"])
    return previous,snapshot_pins,inputs


def main(argv=None):
    import argparse
    import sqlite3
    import subprocess
    import stat
    import time
    from contextlib import closing
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("review-dir","snapshot-dir","pins","journal","output","delegated-key"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--pins-sha256",required=True)
    parser.add_argument("--family",choices=("advertising",),required=True,help="Security must use candidate_package with fresh review")
    parser.add_argument("--authorize-local-delegated-signature",action="store_true",required=True)
    a=parser.parse_args(argv)
    try:
        previous,pins,inputs=load_request(a.review_dir,a.snapshot_dir,a.pins,a.pins_sha256,a.family)
        # A separate, protected journal is never to be pointed at the private memory.
        if a.journal.is_symlink() or not a.journal.parent.is_dir():
            raise ValueError("invalid journal location")
        if not a.journal.exists():
            fd=os.open(a.journal,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        st=a.journal.stat()
        if not stat.S_ISREG(st.st_mode) or (os.name!="nt" and st.st_mode & 0o077):
            raise ValueError("protected private journal required")
        def clock():return time.time_ns()//1000000
        inputs["now_ms"]=clock()
        with closing(sqlite3.connect(a.journal,isolation_level=None)) as db:
            report=stage(db,a.output,previous,pins,lambda f,d:a.delegated_key,clock_ms=clock,**inputs)
        print(trust.canonical(report).decode("ascii"))
        return 0
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error,zipfile.BadZipFile,subprocess.SubprocessError):
        # Do not log paths, secret-provider details, or raw input content.
        print("Private renewal refused; no publication.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
