"""Transactional local rehearsal of unchanged-content renewal.

No network, deployment client, root secret or production signer is built in.
Only a caller-provided rehearsal signing function can return a manifest. The
SQLite image is a local simulator, not the live host or the private memory DB.
"""
import json
import sqlite3
import time

import renewal_authorization as renewal
import trust_policy as trust

HEADERS=b"/*\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n"
LIMITS={"_headers":len(HEADERS)}
for _family in renewal.WINDOW:
    for _suffix,_limit in (("manifest.txt",2048),("domains.txt",4194304),("ATTRIBUTION.txt",65536)):
        LIMITS["signed-"+_family+"-"+_suffix]=_limit
ADS_ONLY={n for n in LIMITS if not n.startswith("signed-security-")}


def _inventory(files):
    if type(files) is not dict or set(files) not in (ADS_ONLY,set(LIMITS)):
        raise ValueError("invalid static snapshot inventory")
    for name,data in files.items():
        if type(data) is not bytes or not 0<len(data)<=LIMITS[name]:
            raise ValueError("static snapshot size")
    if files["_headers"]!=HEADERS:
        raise ValueError("static snapshot headers")
    return {n:trust.digest(b) for n,b in files.items()}


def _identity(pins):
    return trust.digest(trust.canonical(pins))


def connect(path):
    """Dedicated local simulator DB; never point this at a private state store."""
    db=sqlite3.connect(path,isolation_level=None)
    try:
        # Refuse unrelated existing databases instead of adding tables to them.
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables not in (set(),{"rehearsal_static_files","rehearsal_static_head"}):
            raise ValueError("dedicated local rehearsal database required")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS rehearsal_static_files (name TEXT PRIMARY KEY, content BLOB NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS rehearsal_static_head (id INTEGER PRIMARY KEY CHECK(id=1), snapshot_sha256 TEXT NOT NULL)")
        db.commit()
        return db
    except BaseException:
        db.close()
        raise


def _read(db):
    lengths=db.execute("SELECT name,length(content) FROM rehearsal_static_files LIMIT 8").fetchall()
    if len(lengths)>len(LIMITS) or any(n not in LIMITS or type(k) is not int or not 0<k<=LIMITS[n] for n,k in lengths):
        raise ValueError("invalid stored snapshot size")
    files=dict(db.execute("SELECT name,content FROM rehearsal_static_files"))
    pins=_inventory(files)
    row=db.execute("SELECT snapshot_sha256 FROM rehearsal_static_head WHERE id=1").fetchone()
    if not row or row[0]!=_identity(pins):
        raise ValueError("stored snapshot identity mismatch")
    return files,pins


def initialize(db, files, independent_pins):
    """Explicit first fixture installation. Never reset an existing image."""
    pins=_inventory(files)
    if pins!=independent_pins or db.in_transaction:
        raise ValueError("independent initial pins required")
    db.execute("BEGIN IMMEDIATE")
    try:
        if db.execute("SELECT 1 FROM rehearsal_static_head LIMIT 1").fetchone() or db.execute("SELECT 1 FROM rehearsal_static_files LIMIT 1").fetchone():
            raise ValueError("snapshot already initialized")
        db.executemany("INSERT INTO rehearsal_static_files VALUES (?,?)",sorted(files.items()))
        db.execute("INSERT INTO rehearsal_static_head VALUES (1,?)",(_identity(pins),))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return _identity(pins)


def observe(db, independent_pins):
    """Read an immutable snapshot under a single SQLite read transaction."""
    if db.in_transaction:
        raise ValueError("unexpected transaction")
    db.execute("BEGIN")
    try:
        files,pins=_read(db)
        if pins!=independent_pins:
            raise ValueError("snapshot differs from independent record")
        db.commit()
        return files
    except BaseException:
        db.rollback()
        raise


def _activate(db, expected_pins, files, new_pins, check_deadline):
    """CAS complete local image in one transaction. Stale writers cannot win."""
    if _inventory(files)!=new_pins or db.in_transaction:
        raise ValueError("invalid staged image")
    db.execute("BEGIN IMMEDIATE")
    try:
        _,current=_read(db)
        if current!=expected_pins:
            raise ValueError("stale snapshot; re-observe against independent record")
        db.execute("DELETE FROM rehearsal_static_files")
        db.executemany("INSERT INTO rehearsal_static_files VALUES (?,?)",sorted(files.items()))
        db.execute("UPDATE rehearsal_static_head SET snapshot_sha256=? WHERE id=1",(_identity(new_pins),))
        # Reread the entire candidate before committing; any failure rolls back.
        _,stored=_read(db)
        if stored!=new_pins:
            raise ValueError("staged readback mismatch")
        # Lock acquisition and disk writes can take time; check while rollback is still possible.
        check_deadline()
        db.commit()
    except BaseException:
        db.rollback()
        raise


def tick(host_db, journal_db, independent_pins, rehearsal_signer, *, clock_ms=None, **inputs):
    """Reserve -> sign fixture -> reverify -> CAS local image.

    A failed signer or invalid signature leaves the old image untouched. The
    reservation is intentionally retained to retry identical bytes. A stale
    independent snapshot is refused before contacting the signer. A concurrent
    update between signing and CAS is refused instead of losing peer changes.
    """
    if host_db is journal_db or not callable(rehearsal_signer):
        raise ValueError("separate rehearsal journal and signer required")
    # Reject two connections to the same persistent database before writing.
    def database_path(db):
        return db.execute("PRAGMA database_list").fetchone()[2]
    first,second=database_path(host_db),database_path(journal_db)
    if first and first==second:
        raise ValueError("separate rehearsal journal required")
    # Default to monotonic elapsed time relative to the independently supplied
    # observation time, including on synthetic fixtures. A live adapter may
    # supply a trusted wall clock, but cannot move the observation backwards.
    start=inputs.get('now_ms')
    if not trust.number(start) or (clock_ms is not None and not callable(clock_ms)):
        raise ValueError('invalid renewal clock')
    monotonic_start=time.monotonic_ns()
    latest=start
    def now():
        nonlocal latest
        elapsed=max(0,(time.monotonic_ns()-monotonic_start)//1000000)
        value=start+elapsed if clock_ms is None else clock_ms()
        if not trust.number(value) or value<latest:
            raise ValueError('renewal clock moved backwards or invalid')
        latest=value
        return value
    previous=observe(host_db,independent_pins)
    # This first parse is only an early rejection gate, never authorization.
    # reserve() independently authenticates the complete canonical document.
    raw=inputs.get("authorization")
    if type(raw) is not bytes or not 0<len(raw)<=8192:
        raise ValueError("invalid authorization input")
    candidate=json.loads(raw)
    family=candidate.get("family") if type(candidate) is dict else None
    if not isinstance(family,str) or family not in renewal.WINDOW:
        raise ValueError("invalid renewal family")
    prefix="signed-"+family
    if (previous.get(prefix+"-manifest.txt")!=inputs.get("predecessor")
            or previous.get(prefix+"-domains.txt")!=inputs.get("body")
            or previous.get(prefix+"-ATTRIBUTION.txt")!=inputs.get("attribution")):
        raise ValueError("predecessor differs from hosted snapshot")
    # Revalidate against fresh time before requesting a signature.
    plan=renewal.reserve(journal_db,**dict(inputs,now_ms=now()))
    if plan["family"]!=family:
        raise ValueError("inconsistent authenticated family")
    # The predecessor is authenticated by reserve, and its validity ends
    # earlier than the authorized successor. Never activate after that bound.
    deadline=int(inputs["predecessor"].split(b"\n")[3])
    def check_deadline():
        current=now()
        if current>=deadline:
            raise ValueError("renewal predecessor expired during cycle")
        return current
    check_deadline()
    signed=rehearsal_signer(dict(plan))
    files,receipt=renewal.stage_snapshot(journal_db,plan,signed,previous,independent_pins,
                                         **dict(inputs,now_ms=check_deadline()))
    _activate(host_db,independent_pins,files,receipt["files_sha256"],check_deadline)
    return _receipt(plan,independent_pins,receipt)


def tick_delegated(host_db, journal_db, independent_pins, key_supplier, *, clock_ms, **inputs):
    """Run the full local renewal with the bounded delegated signing adapter.

    Still a disposable local image; no hosting API, production credential or
    publication authorization is provided by this entry point.
    """
    def signer(plan):
        wire,_=renewal.sign_reserved(journal_db,plan,key_supplier,clock_ms=clock_ms,**inputs)
        return wire
    return tick(host_db,journal_db,independent_pins,signer,clock_ms=clock_ms,**inputs)


def _receipt(plan,previous_pins,receipt):
    return {"schema":"pepouz.filterlab.renewal-cycle.rehearsal.v1","family":plan["family"],
            "sequence":plan["sequence"],"previous_snapshot_sha256":_identity(previous_pins),
            "snapshot_sha256":_identity(receipt["files_sha256"]),"files_sha256":receipt["files_sha256"],
            "local_atomic_activation":True,"operational_approval":False,"publication_authorized":False}


def recover_activated(host_db,journal_db,previous_pins,plan,**inputs):
    """Recover a lost acknowledgement after a local CAS, never deploy/sign.

    The caller retains independent pins for the preceding complete image and
    the immutable reservation. Reconstruct that image from the currently
    observed image and the independently pinned preceding manifest. Reverify
    the reservation, authorization, exact changed manifest and signature.
    A concurrent peer update, unauthenticated predecessor, expired authority
    or incomplete activation is refused; never derive trust from the DB head.
    """
    if host_db is journal_db or host_db.in_transaction or journal_db.in_transaction:
        raise ValueError("separate idle rehearsal databases required")
    if type(plan) is not dict or not isinstance(plan.get("family"),str) or plan["family"] not in renewal.WINDOW:
        raise ValueError("invalid recovery plan")
    first=host_db.execute("PRAGMA database_list").fetchone()[2]
    second=journal_db.execute("PRAGMA database_list").fetchone()[2]
    if first and first==second:
        raise ValueError("separate rehearsal journal required")
    name="signed-"+plan["family"]+"-manifest.txt"
    host_db.execute("BEGIN")
    try:
        current,current_pins=_read(host_db)
        predecessor=inputs.get("predecessor")
        if (name not in current or type(predecessor) is not bytes
                or current[name]==predecessor):
            raise ValueError("no activated successor")
        previous=dict(current)
        previous[name]=predecessor
        if _inventory(previous)!=previous_pins:
            raise ValueError("reconstructed predecessor differs from independent pins")
        staged,receipt=renewal.stage_snapshot(journal_db,plan,current[name],previous,previous_pins,**inputs)
        if staged!=current or receipt["files_sha256"]!=current_pins:
            raise ValueError("activated successor differs from authenticated stage")
        host_db.commit()
    except BaseException:
        host_db.rollback()
        raise
    return _receipt(plan,previous_pins,receipt)
