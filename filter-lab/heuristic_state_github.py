#!/usr/bin/env python3
"""Private GitHub draft storage for encrypted research history.

No repository/release creation, public release, filter upload, or signing here.
Only a dedicated pre-provisioned private repository and draft are accepted.
"""
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
import heuristic_state as state
import heuristic_lifecycle as life

REPO="aurelien8485838/Pepouz-Filter-Lab-State"
REPO_ID=1502781293
RELEASE_ID=488713117
TAG="filter-lab-state-v1"
# Name already carried by the private state release: compared with it, never rename.
TITLE="Filter Lab encrypted state (unpublished)"
BODY="Reserved for encrypted state backups. Never publish this draft."
API="https://api.github.com"
UPLOAD="https://uploads.github.com"
REDIRECT_HOSTS={"release-assets.githubusercontent.com","objects.githubusercontent.com","github-releases.githubusercontent.com"}
NAME=re.compile(r"history-(\d{1,12})-([a-f0-9]{64})\.bin")
MAX_META=256*1024

class HttpRefused(ValueError):
    """Report only a bounded status class; never retain response text or URL."""
    CODES=frozenset((401,403,404,429))
    def __init__(self,status):
        self.status=status if type(status) is int and status in self.CODES else 0
        super().__init__("GitHub HTTP request refused")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

class GitHub:
    def __init__(self, token, release_id):
        if not isinstance(token,str) or not re.fullmatch(r"github_pat_[A-Za-z0-9_]{20,250}",token):raise ValueError("dedicated fine-grained token required")
        if type(release_id) is not int or release_id!=RELEASE_ID:raise ValueError("qualified draft identity required")
        self.token=token;self.release_id=release_id
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def request(self,method,url,*,data=None,accept="application/vnd.github+json",expected=(200,),limit=MAX_META,redirect=False):
        parsed=urllib.parse.urlsplit(url)
        if parsed.scheme!="https" or parsed.netloc not in ("api.github.com","uploads.github.com") or not (parsed.path=="/repos/"+REPO or parsed.path.startswith("/repos/"+REPO+"/")):
            raise ValueError("endpoint refused")
        headers={"Authorization":"Bearer "+self.token,"Accept":accept,"X-GitHub-Api-Version":"2022-11-28","User-Agent":"Pepouz-Filter-Lab-State/1"}
        if data is not None:headers["Content-Type"]="application/octet-stream"
        req=urllib.request.Request(url,data=data,headers=headers,method=method)
        try:
            response=self.opener.open(req,timeout=45)
        except urllib.error.HTTPError as ex:
            if not (redirect and method=="GET" and ex.code==302):
                status=ex.code;ex.close()
                raise HttpRefused(status) from None
            location=ex.headers.get("Location","");ex.close()
            target=urllib.parse.urlsplit(location)
            if target.scheme!="https" or target.netloc not in REDIRECT_HOSTS or target.fragment or not target.path:raise ValueError("download redirect refused")
            req=urllib.request.Request(location,headers={"Accept":"application/octet-stream","User-Agent":"Pepouz-Filter-Lab-State/1"},method="GET")
            # Deliberately no Authorization or other token on redirect.
            response=self.opener.open(req,timeout=45)
        with response:
            if response.status not in expected:raise ValueError("unexpected status")
            length=response.headers.get("Content-Length")
            if length is not None and (not length.isdecimal() or int(length)>limit):raise ValueError("response bounds")
            blob=response.read(limit+1)
            if len(blob)>limit or length is not None and len(blob)!=int(length):raise ValueError("response bounds")
            return blob
    def repo(self):
        return json.loads(self.request("GET",API+"/repos/"+REPO))
    def release(self):
        return json.loads(self.request("GET",f"{API}/repos/{REPO}/releases/{self.release_id}"))
    def assets(self):
        return json.loads(self.request("GET",f"{API}/repos/{REPO}/releases/{self.release_id}/assets?per_page=100"))
    def download(self,asset_id):
        return self.request("GET",f"{API}/repos/{REPO}/releases/assets/{state.integer(asset_id,1,2**63-1)}",accept="application/octet-stream",limit=state.MAX_SEALED,redirect=True)
    def upload(self,name,blob):
        if not NAME.fullmatch(name) or not 0<len(blob)<=state.MAX_SEALED:raise ValueError("upload bounds")
        return json.loads(self.request("POST",f"{UPLOAD}/repos/{REPO}/releases/{self.release_id}/assets?name={name}",data=blob,expected=(201,)))
    def delete(self,asset_id):
        self.request("DELETE",f"{API}/repos/{REPO}/releases/assets/{state.integer(asset_id,1,2**63-1)}",expected=(204,),limit=0)

@dataclass(frozen=True)
class Asset:
    id:int
    slot:int
    sha:str
    size:int

def target_check(client):
    repo=client.repo();release=client.release()
    if repo.get("id")!=REPO_ID or repo.get("full_name")!=REPO or repo.get("private") is not True or repo.get("visibility")!="private" or repo.get("fork") is not False or repo.get("has_pages") is not False or repo.get("archived") is not False or repo.get("disabled") is not False:
        raise ValueError("private dedicated target required")
    if client.release_id!=RELEASE_ID or release.get("id")!=RELEASE_ID or release.get("name")!=TITLE or release.get("body")!=BODY or release.get("prerelease") is not False or release.get("draft") is not True or release.get("tag_name")!=TAG or release.get("published_at") is not None:
        raise ValueError("unpublished dedicated draft required")

def asset(raw):
    name=raw.get("name")
    m=NAME.fullmatch(name) if isinstance(name,str) else None
    if not m or raw.get("state")!="uploaded":raise ValueError("unexpected asset")
    slot=int(m[1]);sha=m[2]
    if raw.get("digest")!="sha256:"+sha:raise ValueError("asset digest metadata")
    return Asset(state.integer(raw.get("id"),1,2**63-1),slot,sha,state.integer(raw.get("size"),1,state.MAX_SEALED))

def inventory(client):
    target_check(client)
    raw=client.assets()
    if not isinstance(raw,list) or len(raw)>3:raise ValueError("inventory capacity")
    items=sorted((asset(a) for a in raw),key=lambda a:a.slot)
    if len({a.slot for a in items})!=len(items) or len({a.id for a in items})!=len(items):raise ValueError("ambiguous state versions")
    return items

def read(client,a,key,minimum_slot,maximum_slot):
    blob=client.download(a.id)
    if len(blob)!=a.size or hashlib.sha256(blob).hexdigest()!=a.sha:raise ValueError("asset integrity")
    db,header=state.restore(blob,key,minimum_slot=minimum_slot,maximum_slot=maximum_slot)
    if header["slot"]!=a.slot:db.close();raise ValueError("asset slot")
    return db,header

def inspect_history(client,key,at,*,anchor_slot=None,anchor_sha256=None):
    """Read-only operator receipt; authenticate every retained version and ancestry.
    A valid ciphertext alone is not independent proof of absence of rollback.
    """
    now=life.stamp(at)//21600
    if (anchor_slot is None)!=(anchor_sha256 is None):
        raise ValueError("both independent anchor fields required")
    if anchor_slot is not None:
        state.integer(anchor_slot,1,now)
        if not isinstance(anchor_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",anchor_sha256):
            raise ValueError("invalid anchor")
    before=inventory(client)
    if anchor_slot is not None and not any(a.slot==anchor_slot and a.sha==anchor_sha256 for a in before[-2:]):
        raise ValueError("independent anchor missing")
    result=[]
    prev=None
    for a in before:
        db,h=read(client,a,key,0,now)
        db.close()
        if prev is not None and h["parent_sha256"]!=prev.sha:
            raise ValueError("history ancestry")
        result.append({"slot":a.slot,"sha256":a.sha,"bytes":a.size,"rows":h["rows"]})
        prev=a
    if inventory(client)!=before:raise ValueError("inventory changed during inspection")
    status=("EMPTY_READ_ONLY" if not before else "INTERRUPTION_REVIEW_REQUIRED" if len(before)==3 else
            "AUTHENTICATED_ANCHORED" if anchor_slot is not None else "AUTHENTICATED_UNANCHORED")
    return {"schema":"pepouz-private-state-inspection-v1","status":status,"repository_id":REPO_ID,
            "release_id":RELEASE_ID,"generations":result,"independent_anchor_present":anchor_slot is not None,
            "writes_performed":False,"write_permission_verified":False,"operational_approval":False,
            "publication_authorized":False,"signing_performed":False}


def advance(client,key,rows,sources,at,*,complete,minimum_slot,bootstrap=False,checkpoint_sha256=None):
    """Single-writer operation. Keep two verified generations; do not silently
    fall back to an older generation after corruption, or bootstrap on miss.
    A concurrent writer is detected before cleanup; no atomic server CAS.
    """
    if complete is not True:raise ValueError("complete acquisition required")
    now=life.stamp(at);slot=now//21600
    state.integer(minimum_slot,0,slot)
    if bootstrap is True:
        if minimum_slot!=0 or checkpoint_sha256 is not None:raise ValueError("bootstrap anchor")
    elif minimum_slot<=0 or checkpoint_sha256 is None:
        raise ValueError("independent anchor required")
    if checkpoint_sha256 is not None and (not isinstance(checkpoint_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",checkpoint_sha256) or bootstrap or minimum_slot==0):
        raise ValueError("independent checkpoint")
    before=inventory(client)
    if before:
        if bootstrap:raise ValueError("refuse bootstrap over history")
        # A previous successful scheduled artifact anchors the exact ciphertext.
        # Allow at most one authenticated descendant after interrupted reporting.
        if checkpoint_sha256 is not None:
            matching=[a for a in before if a.slot==minimum_slot and a.sha==checkpoint_sha256]
            if len(matching)!=1 or matching[0] not in before[-2:]:
                raise ValueError("checkpoint absent or changed")
            anchored,_=read(client,matching[0],key,minimum_slot,minimum_slot);anchored.close()
            if matching[0]!=before[-1]:
                descendant,h=read(client,before[-1],key,minimum_slot+1,slot);descendant.close()
                if h["parent_sha256"]!=checkpoint_sha256:raise ValueError("checkpoint ancestry")
        # A previous interruption after upload may leave three. Authenticate
        # both survivors before removing only the oldest. Never roll back.
        if len(before)==3:
            latest,_=read(client,before[-1],key,minimum_slot,slot);latest.close()
            previous,_=read(client,before[-2],key,0,before[-1].slot-1);previous.close()
            if inventory(client)!=before:raise ValueError("remote state changed before recovery")
            target_check(client);client.delete(before[0].id)
            if inventory(client)!=before[1:]:raise ValueError("recovery cleanup verification")
            before=before[1:]
        db,header=read(client,before[-1],key,minimum_slot,slot)
        recovered=checkpoint_sha256 is not None and before[-1].sha!=checkpoint_sha256
        if header["slot"]==slot or recovered:
            db.close()
            return {"schema":"pepouz-private-remote-history-v1","status":"REMOTE_RESEARCH_HISTORY_RECOVERED" if recovered and header["slot"]!=slot else "REMOTE_RESEARCH_HISTORY_ALREADY_UPDATED",
                "slot":header["slot"],"encrypted_sha256":before[-1].sha,"encrypted_bytes":before[-1].size,
                "previous_slot":before[-2].slot if len(before)==2 else None,
                "operational_approval":False,"publication_authorized":False,"signing_performed":False,
                "independent_rollback_anchor_verified":checkpoint_sha256 is not None}
    else:
        if bootstrap is not True or minimum_slot!=0:raise ValueError("explicit initial bootstrap required")
        import sqlite3
        db=sqlite3.connect(":memory:",isolation_level=None);db.execute("PRAGMA temp_store=MEMORY");db.execute("PRAGMA trusted_schema=OFF");db.executescript(life.DDL)
    try:
        # Lifecycle validates clocks and complete population in one transaction.
        result=life.update(db,rows,sources,at,complete=True)
        sealed,header=state.pack(db,key,parent_sha256=before[-1].sha if before else None)
    finally:db.close()
    if inventory(client)!=before:raise ValueError("remote state changed before upload")
    sha=hashlib.sha256(sealed).hexdigest()
    new=asset(client.upload(f"history-{slot}-{sha}.bin",sealed))
    if new.slot!=slot or new.sha!=sha or new.size!=len(sealed):raise ValueError("upload metadata")
    # Verify uploaded ciphertext, authentication and logical row schema
    # before any old generation can be removed.
    verified,restored=read(client,new,key,slot,slot);verified.close()
    if restored!=header:raise ValueError("readback mismatch")
    after=inventory(client)
    if after!=before+[new]:raise ValueError("remote state changed after upload")
    if len(after)==3:
        # This is the only allowed deletion: oldest verified-previous candidate.
        # Check again that the dedicated repo remains private and draft.
        target_check(client);client.delete(after[0].id)
        if inventory(client)!=after[1:]:raise ValueError("cleanup verification")
    return {"schema":"pepouz-private-remote-history-v1","status":"REMOTE_RESEARCH_HISTORY_UPDATED",
        "slot":slot,"encrypted_sha256":sha,"encrypted_bytes":len(sealed),"previous_slot":before[-1].slot if before else None,
        "lifecycle":result,"operational_approval":False,"publication_authorized":False,"signing_performed":False,
        "independent_rollback_anchor_verified":checkpoint_sha256 is not None}
