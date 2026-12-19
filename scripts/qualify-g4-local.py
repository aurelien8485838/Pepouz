"""Local operator qualification only; never upload or publish."""
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import time
from types import SimpleNamespace
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = Path("C:/Pepouze-Crypto")
KEY = "e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
PSL = "16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
G3 = "ce6afbb1023cf1bffd0b8430b025c22154b945f1105e26547a804ea5a558ab98"
SOURCE = "ab12df220d2c20e659b66e65f8a015cb4c6eafa863d7312c605d7efefbe93d55"
BODY = "89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c"
ATTR = "46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301"
HOST = "https://pepouze-filters.pages.dev/"

def load(name):
    scripts = HERE/"scripts" if (HERE/"scripts").is_dir() else HERE
    spec = importlib.util.spec_from_file_location(name, scripts/(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

# Reviewed public predecessor, bundled with the operator pack.
PRIOR_EXPIRY = 1798788048995
PRIOR_REPORT = "647bed4d0e65a6285a9818e7822a2931476fd38b032fe30274bb7d879d9af3e6"

def previous():
    path=HERE/"G3-previous"
    for name,pin,limit in (
        ("delivery-review.json",PRIOR_REPORT,65536),
        ("distribution/signed-advertising-manifest.txt",G3,2048),
        ("distribution/signed-advertising-domains.txt",BODY,4194304)):
        item=path/name
        if not item.is_file() or item.is_symlink() or item.stat().st_size>limit or sha(item)!=pin:
            raise ValueError("G3 public de reference non conforme : "+name)
    return path.resolve()

def signing_window(now_ms):
    # Preserve the established 14-day term while adding at least 7 days.
    return type(now_ms) is int and PRIOR_EXPIRY-7*86400000<=now_ms<PRIOR_EXPIRY

def archive(dest, candidate, package=None, prior=None):
    # Explicit roots/files only. Never traverse the crypto root or private keys.
    files = [(candidate/n, "candidate/"+n) for n in
             ("source.hosts","candidate.txt","ATTRIBUTION.txt","review.json")]
    if package:
        # Exact public files only; never recursively collect a directory.
        names=(
            "delivery/delivery-review.json",
            "delivery/android-review/bootstrap-review.txt",
            "delivery/android-review/overlay-review.json",
            "delivery/distribution/android-profile-candidate.json",
            "delivery/distribution/signed-advertising-domains.txt",
            "delivery/distribution/signed-advertising-manifest.txt",
            "delivery/distribution/signed-advertising-public.der",
            "delivery/distribution/verification.json",
            "delivery/android-review/assets/review.json",
            "delivery/android-review/assets/signed-advertising-domains.txt",
            "delivery/android-review/assets/signed-advertising-manifest.txt",
            "delivery/android-review/assets/signed-advertising-public.der",
            "hosting/export-review.json",
            "hosting/public/ATTRIBUTION.txt",
            "hosting/public/PEPOUZE-CHANGES.txt",
            "hosting/public/signed-advertising-domains.txt",
            "hosting/public/signed-advertising-manifest.txt",
            "hosting/public/_headers",
            "renewal-review.json")
        files.extend((package/n,"G4/"+n) for n in names)
        for n in ("delivery-review.json","distribution/signed-advertising-manifest.txt",
                  "distribution/signed-advertising-domains.txt"):
            files.append((prior/n,"G3/"+n))
    with zipfile.ZipFile(dest,"x",compression=zipfile.ZIP_DEFLATED) as z:
        for p,n in files:
            if p.is_symlink() or p.suffix.lower() in (".pem",".key",".p12",".pfx"):
                raise ValueError("Fichier non autorise dans archive")
            z.write(p,n)
    with zipfile.ZipFile(dest) as z:
        if z.testzip() is not None:
            raise ValueError("Archive invalide")

def main():
    now=time.time_ns()//1000000
    if not signing_window(now):
        if now>=PRIOR_EXPIRY:
            print("G3 expiree : nouvelle revue de recuperation requise. Aucune signature.")
        else:
            print("Trop tot pour renouveler G3 utilement. Relancer du 26 au 28 decembre 2026.")
        return 3
    if not ROOT.is_dir():
        raise ValueError("C:/Pepouze-Crypto introuvable")
    root=ROOT.resolve()
    key=root/"Public"/"ads-public.pem"
    private=root/"Prive"/"ads-private.pem"
    psl=root/"public_suffix_list.dat"
    if not shutil.which("openssl"):
        raise ValueError("OpenSSL absent du PATH (Git pour Windows requis).")
    if not private.is_file() or sha(key)!=KEY or sha(psl)!=PSL:
        raise ValueError("Cle existante ou PSL non conforme. Ne pas recreer de cle.")
    prior=previous()
    work=root/("Qualification-G4-"+datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    work.mkdir()
    candidate=work/"candidate"
    acquisition=load("acquire-j3-adaway")
    if input("Autorises-tu une nouvelle acquisition AdAway HTTPS pour qualification G4 seulement ? OUI : ").strip()!="OUI":
        return 3
    print("Acquisition HTTPS AdAway et reconstruction locale...")
    acquisition.acquire(psl,PSL,candidate)
    checked=acquisition.verify_acquired(candidate,psl,PSL,require_recent=True)
    print(json.dumps(checked,indent=2))
    if (checked["source_sha256"], checked["candidate_sha256"], checked["attribution_sha256"],
        checked["candidate_domains"])!=(SOURCE,BODY,ATTR,6538):
        out=work/"Pepouz-G4-candidat-a-revoir.zip"
        archive(out,candidate)
        print("SOURCE MODIFIEE. Signature interdite avant revue.")
        print("Transmettre uniquement :",out)
        return 2
    print("Corpus et attribution identiques a ceux precedemment revus.")
    print("Lis le fichier d'attribution :",candidate/"ATTRIBUTION.txt")
    print("Licence CC BY 3.0, attribution et notice des transformations conservees.")
    print("Aucun deploiement ni publication. Tu peux couper Internet pour signer.")
    if input("Confirmer cette revue et signer localement ? Taper OUI : ").strip()!="OUI":
        print("Signature annulee.")
        return 3
    if not signing_window(time.time_ns()//1000000):
        raise ValueError("Fenetre de signature fermee pendant la revue. Aucune signature.")
    package=work/"G4"
    args=SimpleNamespace(previous=prior,candidate=candidate,private_key=private,public_key=key,
        psl=psl,output=package,source="adaway",key_sha256=KEY,psl_sha256=PSL,
        body_sha256=BODY,attribution_sha256=ATTR,previous_manifest_sha256=G3,
        body_url=HOST+"signed-advertising-domains.txt",
        manifest_url=HOST+"signed-advertising-manifest.txt",
        rights_reviewed=True,valid_days=14,hosting_profile="cloudflare-static")
    review=load("prepare-j3-renewal").prepare_package(args)
    if review["sequence"]!=4 or review["previous_manifest_sha256"]!=G3:
        raise ValueError("Continuite G3 vers G4 non etablie")
    out=work/"Pepouz-G4-signe-pour-qualification.zip"
    archive(out,candidate,package,prior)
    print("G4 signe localement, precontrole reussi. AUCUN DEPLOIEMENT.")
    print("Transmettre uniquement ce ZIP :",out)
    print("SHA256 :",sha(out))
    return 0

if __name__=="__main__":
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt) as exc:
        print("Qualification interrompue :",exc)
        sys.exit(1)
