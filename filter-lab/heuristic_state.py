#!/usr/bin/env python3
"""Authenticated encrypted, bounded logical backups of research history.
No APK, filters, signing keys or Android state. No plaintext temporary files.
"""
import functools
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import subprocess
import heuristic_lifecycle as life

MAGIC=b"PEPOUZ-HISTORY-ENC-V1\0"
NONCE_BYTES=16
MAX_SEALED=64*1024*1024
MAX_CLEAR=384*1024*1024
MAX_LINE=2048
FIELDS=14
STATES={"OBSERVATION_ONLY","SOURCE_CLOCK_REFUSED","SOURCE_CLOCK_EXPIRED","SOURCE_TIME_UNVERIFIED","RECENT_PUBLICATION_REVIEW_ONLY","ABSENT_REVIEW_ONLY"}
KEY_NAME="PEPOUZ_FILTER_STATE_KEY"

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"

def master(value):
    if not isinstance(value,str) or not re.fullmatch(r"[a-fA-F0-9]{64}",value):raise ValueError("state key format")
    key=bytes.fromhex(value)
    if len(set(key))<8:raise ValueError("state key insufficient variation")
    return key

def derive(key,label,nonce):
    if not isinstance(key,bytes) or len(key)!=32:raise ValueError("state key")
    return hmac.digest(key,MAGIC+label+nonce,"sha256")

@functools.lru_cache(maxsize=1)
def salt_option():
    # OpenSSL 3.2+ changed the default salt length from 8 to 16.
    # Older 3.x releases do not support -saltlen and default to 8.
    r=subprocess.run(["openssl","enc","-help"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    if b"-saltlen" in r.stdout+r.stderr:return ["-saltlen","8"]
    v=subprocess.run(["openssl","version"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True)
    if not re.match(rb"OpenSSL 3\.[01]\.",v.stdout):raise ValueError("unsupported OpenSSL salt semantics")
    return []

def cipher(data,key,nonce,decrypt=False):
    # Per-envelope randomly derived high-entropy passphrase; explicit 8-byte
    # salt for OpenSSL 3.x compatibility. HMAC authenticates ciphertext first.
    secret=derive(key,b"encryption:",nonce).hex()
    env=dict(os.environ)
    env.pop(KEY_NAME,None)
    for k in ("PEPOUZ_STATE_TOKEN","GH_TOKEN","GITHUB_TOKEN","PEPOUZ_STATE_RELEASE_ID"):env.pop(k,None)
    env["PEPOUZ_EPHEMERAL_ENCRYPTION_PASS"]=secret
    args=["openssl","enc","-aes-256-cbc","-pbkdf2","-iter","200000","-md","sha256",
          "-S",nonce[:8].hex(),"-pass","env:PEPOUZ_EPHEMERAL_ENCRYPTION_PASS"]
    args.extend(salt_option())
    if decrypt:args.append("-d")
    r=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,timeout=90,check=True)
    return r.stdout

def seal(compressed,key,*,nonce=None):
    if not isinstance(compressed,bytes) or not 0<len(compressed)<MAX_SEALED-128:raise ValueError("compressed bounds")
    nonce=os.urandom(NONCE_BYTES) if nonce is None else nonce
    if not isinstance(nonce,bytes) or len(nonce)!=NONCE_BYTES:raise ValueError("nonce")
    payload=MAGIC+nonce+cipher(compressed,key,nonce)
    result=payload+hmac.digest(derive(key,b"authentication:",nonce),payload,"sha256")
    if len(result)>MAX_SEALED:raise ValueError("sealed bounds")
    return result

def unseal(blob,key):
    if not isinstance(blob,bytes) or not len(MAGIC)+NONCE_BYTES+32+16<=len(blob)<=MAX_SEALED or not blob.startswith(MAGIC):
        raise ValueError("envelope")
    nonce=blob[len(MAGIC):len(MAGIC)+NONCE_BYTES]
    payload,tag=blob[:-32],blob[-32:]
    mac=hmac.digest(derive(key,b"authentication:",nonce),payload,"sha256")
    if not hmac.compare_digest(mac,tag):raise ValueError("authentication refused")
    return cipher(payload[len(MAGIC)+NONCE_BYTES:],key,nonce,True)

def integer(x,lo=0,hi=2**40):
    if type(x) is not int or not lo<=x<=hi:raise ValueError("integer")
    return x

def row_valid(row,last_slot,last_second):
    if not isinstance(row,(list,tuple)) or len(row)!=FIELDS:raise ValueError("row")
    name,family,scope,hint,first,last,slot,streak,appearances,evidence,changed,ttl,present,state=row
    if life.c.domain(name)!=name or family not in ("advertising","security") or scope not in ("exact-review-only","url-observation-only"):
        raise ValueError("scope")
    if family=="advertising" and hint!="ads-or-tracker" or family=="security" and (hint=="ads-or-tracker" or scope!="exact-review-only"):raise ValueError("hint")
    if hint not in life.HINTS or ttl!=life.HINTS[hint]*3600:raise ValueError("ttl")
    integer(first);integer(last,first,last_second);integer(slot,0,last_slot)
    if last//21600!=slot:raise ValueError("slot")
    integer(appearances,1);integer(streak,1,appearances);integer(changed,0,appearances-1)
    if not isinstance(evidence,str) or not life.HEX.fullmatch(evidence) or type(present) is not int or present not in (0,1) or state not in STATES:raise ValueError("state")
    if (present==0)!=(state=="ABSENT_REVIEW_ONLY") or (present==1 and slot!=last_slot):raise ValueError("presence")
    if present==1 and ((scope=="url-observation-only")!=(state=="OBSERVATION_ONLY")):raise ValueError("observation scope")

def header_valid(header):
    if not isinstance(header,dict) or set(header)!={"schema","slot","second","rows","parent_sha256"} or header["schema"]!="pepouz-private-history-logical-v2":raise ValueError("header")
    slot=integer(header["slot"]);second=integer(header["second"]);count=integer(header["rows"],0,life.MAX_ROWS)
    if second//21600!=slot:raise ValueError("header slot")
    parent=header["parent_sha256"]
    if parent is not None and (not isinstance(parent,str) or not life.HEX.fullmatch(parent)):raise ValueError("parent digest")
    return slot,second,count

def pack(db,key,*,parent_sha256=None):
    if db.in_transaction:raise ValueError("idle history required")
    meta=db.execute("SELECT last_slot,last_second FROM meta WHERE id=1").fetchone()
    if meta is None:raise ValueError("history missing")
    count=db.execute("SELECT count(*) FROM candidates").fetchone()[0]
    header={"schema":"pepouz-private-history-logical-v2","slot":meta[0],"second":meta[1],"rows":count,"parent_sha256":parent_sha256}
    slot,second,count=header_valid(header)
    buf=io.BytesIO();total=0;seen=0
    with gzip.GzipFile(fileobj=buf,mode="wb",mtime=0,compresslevel=5) as z:
        z.write(canonical(header))
        for row in db.execute("SELECT * FROM candidates ORDER BY domain,family,scope"):
            row_valid(row,slot,second)
            line=canonical(list(row));total+=len(line);seen+=1
            if len(line)>MAX_LINE or total>MAX_CLEAR or seen>count:raise ValueError("snapshot capacity")
            z.write(line)
            if buf.tell()>MAX_SEALED-128:raise ValueError("compressed capacity")
    if seen!=count:raise ValueError("snapshot count")
    return seal(buf.getvalue(),key),header

def restore(blob,key,*,minimum_slot,maximum_slot):
    integer(minimum_slot);integer(maximum_slot,minimum_slot)
    raw=unseal(blob,key)
    db=sqlite3.connect(":memory:",isolation_level=None)
    db.execute("PRAGMA trusted_schema=OFF");db.execute("PRAGMA temp_store=MEMORY");db.executescript(life.DDL)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:
            line=z.readline(MAX_LINE+1);header=json.loads(line)
            if line!=canonical(header) or len(line)>MAX_LINE:raise ValueError("header encoding")
            slot,second,count=header_valid(header)
            if not minimum_slot<=slot<=maximum_slot:raise ValueError("snapshot rollback or future")
            total=0;db.execute("BEGIN")
            for _ in range(count):
                line=z.readline(MAX_LINE+1);total+=len(line)
                if not line or len(line)>MAX_LINE or total>MAX_CLEAR:raise ValueError("snapshot expansion")
                row=json.loads(line)
                if line!=canonical(row):raise ValueError("row encoding")
                row_valid(row,slot,second)
                db.execute("INSERT INTO candidates VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",row)
            if z.read(1):raise ValueError("extra snapshot data")
            db.execute("INSERT INTO meta VALUES (1,?,?)",(slot,second));db.commit()
        return db,header
    except BaseException:
        db.close();raise
