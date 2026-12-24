"""Private Ads-only runner checkpoint, with non-force Git ref CAS.

No credentials or key files in the snapshot. No automatic provisioning,
branch deletion, force update or retry of an ambiguous write. The dedicated
private branch must be protected against deletion and non-fast-forward writes.
"""
import base64
import hashlib
import json
import re
import sqlite3
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import ads_pages_checkpoint as checkpoint
import ads_pages_publish as publisher
import ads_pages_worker as worker
import heuristic_state_github as private
import sequence_journal
import trust_policy as trust

BRANCH = "ads-renewal-state"
ATTEMPT_PREFIX = "pepouz-ads-attempt-v1-"
RETRIES = ("-r2","-r3")
NAME = "ads-state.json"
SCHEMA = "pepouz.ads.remote-state.v1"
DB_LIMIT = 256 * 1024
LIMIT = 2 * worker.ARCHIVE_LIMIT + 4 * DB_LIMIT + 65536
SHA = re.compile(r"[0-9a-f]{40}")
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("invalid Git object identity")
    return value


def blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False).hexdigest()


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(value, limit):
    if not isinstance(value, str) or len(value) > 4 * ((limit + 2) // 3):
        raise ValueError("snapshot size")
    raw = base64.b64decode(value, validate=True)
    if not 0 < len(raw) <= limit or encode(raw) != value:
        raise ValueError("snapshot encoding")
    return raw


class GitState:
    """Only fixed private repo/branch; injected request for offline fixtures."""
    def __init__(self, token=None, *, request=None):
        if request is None:
            if not isinstance(token, str) or not re.fullmatch(r"github_pat_[A-Za-z0-9_]{20,250}", token):
                raise ValueError("dedicated private state token required")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), private.NoRedirect())
            def request(method, path, body=None):
                req = urllib.request.Request(private.API + "/repos/" + private.REPO + path,
                    data=None if body is None else trust.canonical(body), method=method,
                    headers={"Authorization":"Bearer "+token, "Accept":"application/vnd.github+json",
                    "Content-Type":"application/json", "X-GitHub-Api-Version":"2022-11-28",
                    "User-Agent":"Pepouz-Ads-State/1"})
                with opener.open(req, timeout=45) as response:
                    raw = response.read(2*LIMIT+1)
                    if len(raw)>2*LIMIT: raise ValueError("Git response bounds")
                    return json.loads(raw)
        self.request = request

    def target(self):
        r = self.request("GET", "")
        if (r.get("id") != private.REPO_ID or r.get("full_name") != private.REPO or
            r.get("private") is not True or r.get("visibility") != "private" or
            any(r.get(k) is not False for k in ("fork","has_pages","archived","disabled"))):
            raise ValueError("dedicated private repository required")

    def head(self):
        r = self.request("GET", "/git/ref/heads/"+BRANCH)
        if r.get("ref") != "refs/heads/"+BRANCH or r.get("object",{}).get("type") != "commit":
            raise ValueError("dedicated branch required")
        return sha(r["object"]["sha"])

    def load(self):
        self.target()
        head = self.head()
        commit = self.request("GET", "/git/commits/"+head)
        if commit.get("sha") != head: raise ValueError("commit identity")
        tree = sha(commit["tree"]["sha"])
        listing = self.request("GET", "/git/trees/"+tree)
        entries = listing.get("tree")
        if (listing.get("sha") != tree or listing.get("truncated") is not False or
            not isinstance(entries,list) or len(entries)!=1):
            raise ValueError("dedicated state inventory")
        entry = entries[0]
        if (entry.get("path"),entry.get("type"),entry.get("mode")) != (NAME,"blob","100644"):
            raise ValueError("dedicated state file required")
        pin = sha(entry["sha"])
        b = self.request("GET", "/git/blobs/"+pin)
        raw = decode(b["content"].replace("\n",""),LIMIT)
        if b.get("encoding")!="base64" or b.get("sha")!=pin or b.get("size")!=len(raw) or blob_id(raw)!=pin:
            raise ValueError("state blob identity")
        if self.head()!=head: raise ValueError("state changed during read")
        return head, raw

    def claim_succession(self, head, sequence):
        """First attempt or bounded retry; each POST has its own create-only witness."""
        try:
            return self.claim_attempt(head,sequence)
        except urllib.error.HTTPError as refused:
            if refused.code!=422:raise
        return self.claim_retry(head,sequence)

    def claim_retry(self, head, sequence):
        """At most two further witnessed POSTs of the identical staged bytes."""
        for suffix in RETRIES:
            try:
                return self.claim_attempt(head,sequence,suffix)
            except urllib.error.HTTPError as refused:
                if refused.code!=422:raise
        raise ValueError("deployment attempts exhausted; operator reconciliation required")

    def claim_attempt(self, head, sequence, suffix=""):
        """Create-only witness, outside the mutable state branch.

        Never accept an already existing ref, even when it points to the same
        commit. Lost create responses are deliberately non-retryable.
        """
        sha(head)
        if not trust.number(sequence,1) or suffix not in ("",)+RETRIES: raise ValueError("invalid attempt sequence")
        self.target()
        if self.head()!=head: raise ValueError("attempt state changed")
        name=ATTEMPT_PREFIX+str(sequence)+suffix
        ref="refs/tags/"+name
        result=self.request("POST","/git/refs",{"ref":ref,"sha":head})
        def exact(value):
            if (value.get("ref")!=ref or value.get("object",{}).get("type")!="commit" or
                value["object"].get("sha")!=head):
                raise ValueError("attempt witness identity")
        exact(result)
        exact(self.request("GET","/git/ref/tags/"+name))
        if self.head()!=head: raise ValueError("attempt state changed after witness")

    def save(self, expected, raw):
        sha(expected)
        if not isinstance(raw,bytes) or not 0<len(raw)<=LIMIT: raise ValueError("snapshot size")
        self.target()
        if self.head()!=expected: raise ValueError("remote state conflict")
        b = self.request("POST","/git/blobs",{"content":encode(raw),"encoding":"base64"})
        if b.get("sha")!=blob_id(raw): raise ValueError("stored blob identity")
        t = self.request("POST","/git/trees",{"tree":[{"path":NAME,"mode":"100644","type":"blob","sha":b["sha"]}]})
        tree = sha(t["sha"])
        c = self.request("POST","/git/commits",{"message":"Persist Ads renewal state "+uuid.uuid4().hex,"tree":tree,"parents":[expected]})
        new = sha(c["sha"])
        if [x.get("sha") for x in c.get("parents",[])]!=[expected] or c.get("tree",{}).get("sha")!=tree:
            raise ValueError("state commit identity")
        # A concurrent sibling cannot fast-forward to this commit.
        self.request("PATCH","/git/refs/heads/"+BRANCH,{"sha":new,"force":False})
        actual, stored = self.load()
        if actual!=new or stored!=raw: raise ValueError("remote state acknowledgement uncertain")
        return new


def snapshot(db, journal, pages, seed):
    record, pin, pending, rp, attempted = checkpoint._read(db)
    constrain(record,seed)
    sequence_journal.schema(journal)
    if journal.in_transaction: raise ValueError("uncommitted signing journal")
    journal.execute("BEGIN")
    try:
        high,*_ = sequence_journal.state(journal,"advertising")
        security,*_ = sequence_journal.state(journal,"security")
        if security or (pending and high!=pending["sequence"]) or (not pending and high>record["accepted_sequence"]):
            raise ValueError("Ads-only journal mismatch")
    finally: journal.rollback()
    archive = None
    if pending:
        publisher._archive(pages,pending)
        archive = encode(worker.bounded(pages,worker.ARCHIVE_LIMIT))
    parts = [db.serialize(),journal.serialize()]
    if any(not 0<len(p)<=DB_LIMIT for p in parts): raise ValueError("database bounds")
    return trust.canonical(dict(schema=SCHEMA,seed_sha256=worker.record_identity(seed),
        checkpoint=encode(parts[0]),journal=encode(parts[1]),pages=archive))


def constrain(record, seed):
    worker.record_identity(seed);worker.record_identity(record)
    if any(record[k]!=seed[k] for k in seed if k not in ("accepted_sequence","snapshot_sha256")):
        raise ValueError("state scope differs from independent seed")
    if record["accepted_sequence"]<seed["accepted_sequence"] or (record["accepted_sequence"]==seed["accepted_sequence"] and record!=seed):
        raise ValueError("state below independent seed")


def restore(raw, db, journal, pages, seed):
    if not isinstance(raw,bytes) or not 0<len(raw)<=LIMIT: raise ValueError("snapshot size")
    obj=json.loads(raw)
    if (type(obj) is not dict or set(obj)!={"schema","seed_sha256","checkpoint","journal","pages"} or
        trust.canonical(obj)!=raw or obj["schema"]!=SCHEMA or obj["seed_sha256"]!=worker.record_identity(seed)):
        raise ValueError("snapshot seed or format")
    for conn,k in ((db,"checkpoint"),(journal,"journal")):
        conn.deserialize(decode(obj[k],DB_LIMIT))
        conn.execute("PRAGMA trusted_schema=OFF")
        if conn.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]: raise ValueError("database integrity")
    _,_,pending,_,_=checkpoint._read(db)
    if pending:
        data=decode(obj["pages"],worker.ARCHIVE_LIMIT)
        with Path(pages).open("xb") as f: f.write(data)
    elif obj["pages"] is not None: raise ValueError("unexpected archive")
    # Full logical validation, not a byte-identical SQLite reserialization.
    snapshot(db,journal,pages,seed)


def verify_access(store, seed, inputs, *, clock_ms, allow_network=False, fetcher=None):
    """Restore the private state and authenticate its host; no write of any kind."""
    from contextlib import closing
    import tempfile
    with tempfile.TemporaryDirectory() as work, closing(sqlite3.connect(":memory:",isolation_level=None)) as db, closing(sqlite3.connect(":memory:",isolation_level=None)) as journal:
        head,raw=store.load()
        restore(raw,db,journal,Path(work)/"pages.zip",seed)
        record,pin,pending,_,attempted=checkpoint._read(db)
        if pending is not None:
            return {"status":"RECONCILE_REQUIRED","state_commit":head,"checkpoint_sha256":pin,
                    "attempted":attempted,"signing_performed":False,"deployment_performed":False}
        _,report=worker.inspect(record,inputs,clock_ms=clock_ms,allow_network=allow_network,fetcher=fetcher)
        return dict(report,status="ACCESS_VERIFIED",renewal_status=report["status"],state_commit=head,
                    signing_performed=False,deployment_performed=False)


def cycle(store, seed, inputs, key_supplier, token_supplier, *, clock_ms,
          allow_network=False, consent=False, fetcher=None, transport_options=None,
          initialize_head=None):
    """One bounded run, safe to restart on a completely fresh runner."""
    from contextlib import closing
    import tempfile
    if type(consent) is not bool: raise ValueError("publication consent must be explicit")
    with tempfile.TemporaryDirectory() as work, closing(sqlite3.connect(":memory:",isolation_level=None)) as db, closing(sqlite3.connect(":memory:",isolation_level=None)) as journal:
        directory=Path(work); pages=directory/"pages.zip"
        network=dict(clock_ms=clock_ms,allow_network=allow_network,fetcher=fetcher)
        if initialize_head is not None:
            if consent: raise ValueError("initialization cannot publish")
            store.target()
            head=store.head()
            if head!=sha(initialize_head): raise ValueError("bootstrap head conflict")
            commit=store.request("GET","/git/commits/"+head)
            tree=sha(commit["tree"]["sha"])
            # GitHub may not expose the canonical empty tree via its Trees API.
            # The pinned commit and exact Git object identity prove emptiness.
            if commit.get("sha")!=head or tree!=EMPTY_TREE:
                raise ValueError("initialization requires an empty dedicated branch")
            worker.inspect(seed,inputs,**network)
            checkpoint.initialize(db,seed,worker.record_identity(seed))
            journal.execute("BEGIN IMMEDIATE");sequence_journal.prepare(journal);journal.commit()
            head=store.save(head,snapshot(db,journal,pages,seed))
            return {"status":"REMOTE_INITIALIZED","state_commit":head}
        head,raw=store.load()
        restore(raw,db,journal,pages,seed)
        def persist():
            nonlocal head
            head=store.save(head,snapshot(db,journal,pages,seed))
        record,pin,pending,rp,_=checkpoint._read(db)
        if pending is None:
            result=checkpoint.stage(db,pin,inputs,journal,directory/"private.zip",pages,key_supplier,**network)
            if result["status"]!="STAGED_PRIVATE":
                return dict(result,state_commit=head)
            persist()
            _,pin,pending,rp,_=checkpoint._read(db)
            if not consent:
                return dict(result,state_commit=head)
        def persist_attempt():
            persist()
            # This create-only witness survives an accidental rollback of the
            # branch to an unattempted snapshot. No token before BOTH writes.
            store.claim_attempt(head,pending["sequence"])
        result=publisher.publish(db,pin,rp,inputs,pages,directory/"attempt.json",
            token_supplier,consent=consent,persist_attempt=persist_attempt,
            claim_retry=lambda:store.claim_retry(head,pending["sequence"]),**network,
            **(transport_options or {}))
        if result["checkpoint_advanced"]: persist()
        return dict(result,state_commit=head)
