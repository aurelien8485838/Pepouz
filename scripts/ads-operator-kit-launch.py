#!/usr/bin/env python3
"""Windows operator launcher: one isolated workspace, no private export."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
WORKSPACE=Path.home()/"Pepouz-Ads-Transition"
SHA=re.compile("[0-9a-f]{64}")


def check():
    manifest=json.loads((ROOT/"KIT-INVENTAIRE.json").read_bytes())
    for name,pin in manifest["files_sha256"].items():
        relative=Path(name)
        p=ROOT/relative
        if relative.is_absolute() or ".." in relative.parts or not SHA.fullmatch(pin):
            raise ValueError("invalid kit manifest")
        if not p.is_file() or p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=pin:
            raise ValueError("kit file differs: "+name)
    if not shutil.which("openssl"):
        raise ValueError("OpenSSL missing from PATH")
    if sys.version_info<(3,11):
        raise ValueError("Python 3.11+ required")
    print("Kit controle. Commit:",manifest["commit"])


def run(name,*args):
    subprocess.run([sys.executable,str(ROOT/"scripts"/name),*map(str,args)],check=True)


def consent(message):
    if input(message+" (OUI) : ").strip()!="OUI":
        raise ValueError("consent absent")


def pin(message):
    value=input(message+" : ").strip().lower()
    if not SHA.fullmatch(value):
        raise ValueError("invalid independent SHA256")
    return value


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("check","capture","keys","export","root","request","sign"))
    a=p.parse_args()
    try:
        check()
        if a.mode=="check":return 0
        print("Dossier operateur local :",WORKSPACE)
        if a.mode=="capture":
            # G3 is the independently pinned default. G4 requires its own pin.
            generation=input("Generation directe hebergee [3] : ").strip() or "3"
            if generation not in ("3","4"):raise ValueError("generation")
            args=["capture","--workspace",WORKSPACE,"--psl",ROOT/"references/public_suffix_list.dat",
                  "--generation",generation,"--allow-network"]
            if generation=="4":args+=["--manifest-sha256",pin("SHA256 G4 communique independamment")]
            run("operate-ads-offline.py",*args)
        elif a.mode=="keys":
            consent("PC hors ligne, dossier non synchronise et prive, autoriser les trois cles distinctes")
            run("operate-ads-offline.py","keys","--workspace",WORKSPACE,"--consent-offline")
        elif a.mode=="export":
            archive=WORKSPACE/"Revue-publique-Ads.zip"
            info=json.loads((WORKSPACE/"public/capture/capture.json").read_bytes())
            args=["--archive",archive,"--generation",str(info["generation"])]
            if info["generation"]==4:args+=["--manifest-sha256",pin("SHA256 G4 communique independamment")]
            run("export-ads-offline-review.py","export","--workspace",WORKSPACE,*args)
            run("export-ads-offline-review.py","verify",*args)
            print("Fichier PUBLIC a transmettre :",archive)
            print("Ne jamais transmettre le dossier private, les mots de passe ou la cle APK.")
        elif a.mode=="root":
            consent("PC hors ligne, revue du corpus et des droits validee, autoriser signature racine")
            inv=pin("SHA256 inventaire confirme independamment")
            root=pin("SHA256 PEM racine confirme independamment")
            run("operate-ads-offline.py","root","--workspace",WORKSPACE,
                "--previous-pins-sha256",inv,"--root-sha256",root,"--rights-reviewed","--consent-offline")
        elif a.mode=="request":
            record=pin("SHA256 record racine confirme independamment")
            run("operate-ads-offline.py","request","--workspace",WORKSPACE,"--record-sha256",record)
        elif a.mode=="sign":
            consent("PC hors ligne, demande de seed revue, autoriser la signature Ads deleguee")
            record=pin("SHA256 record racine confirme independamment")
            request=pin("SHA256 request confirme independamment")
            run("operate-ads-offline.py","sign","--workspace",WORKSPACE,
                "--record-sha256",record,"--request-sha256",request,"--consent-offline")
            print("Dossier public handoff :",WORKSPACE/"public/handoff")
        return 0
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,EOFError):
        print("Operation refusee ou interrompue. Ne pas supprimer ni remplacer les cles.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
