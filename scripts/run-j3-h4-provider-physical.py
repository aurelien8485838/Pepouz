#!/usr/bin/env python3
"""Exercise the existing CI616 debug-only provider recipe on a physical phone.
No installation, no VPN setting changes, no deletion, no user traffic capture.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import time

ROOT=Path(__file__).resolve().parent
PKG="fr.bloquepub.app.experimental"
APK="fda066163f1112937f846a8adf3c7c8e100d1a5e658ddb49452d9f209410bda0"
REPORT="files/doh-recipe.txt"
MARKERS=("Cloudflare benign=4/4 protection=1/1",
         "CleanBrowsing benign=4/4 protection=4/4",
         "PASS injected primary outage; real secondary name=example.com",
         "PASS injected primary outage; real secondary name=sub19.blocked-site-hole-cert.pl",
         "PASS injected dual outage; no unfiltered route",
         "PASS real primary policy response; no fallback",
         "Protective routing=4/4","Tunnel factory=3/3",
         "PEPOUZ_VPN_FACTORY_PASS","PEPOUZ_DOH_RECIPE_PASS")

def verdict(report):
    if len(report.encode("utf-8"))>16384:return False
    lines=report.splitlines()
    return (all(lines.count(m)==1 for m in MARKERS)
            and not any(l.startswith(("FAIL","INCONCLUSIVE","RECIPE_ERROR")) for l in lines)
            and bool(lines) and lines[-1]==MARKERS[-1])

def stat_token(adb):
    try:
        token=adb("shell","run-as",PKG,"stat","-c","%i:%Y:%s",REPORT)
    except RuntimeError:
        return None
    if not re.fullmatch(r"[0-9]+:[0-9]+:[0-9]+",token):
        raise ValueError("Métadonnées du rapport ambiguës")
    if not 0<int(token.rsplit(":",1)[1])<=16384:
        raise ValueError("Taille du rapport invalide")
    return token

def fresh_report(adb,previous,seconds=300,sleep=time.sleep,clock=time.monotonic):
    deadline=clock()+seconds
    while clock()<deadline:
        token=stat_token(adb)
        if token is not None and token!=previous:
            report=adb("shell","run-as",PKG,"cat",REPORT)
            if stat_token(adb)!=token:
                raise ValueError("Rapport modifié pendant la lecture")
            if len(report.encode("utf-8"))>16384:
                raise ValueError("Rapport trop volumineux")
            return report
        sleep(2)
    raise ValueError("Aucun nouveau rapport dans le délai imparti")

def load_device():
    spec=importlib.util.spec_from_file_location("device",ROOT/"collect-j3-device.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if input("Téléphone de test connecté, Pépouz’ active, consentement aux tests DNS fixes ? OUI : ").strip()!="OUI":
        parser.exit(1,"Recette refusée.\n")
    output=args.output
    if output is None:
        folder=Path.home()/"Pepouz-Rapports-H4"
        folder.mkdir(exist_ok=True)
        output=folder/("H4-secours-CI616-"+datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")+".json")
    if output.exists():parser.error("Le rapport doit être un nouveau fichier.")
    dev=load_device()
    result={"schema":"pepouz-h4-provider-physical-v1","apk_sha256":APK,"networks":[],
            "status":"INCOMPLETE","operational_approval":False,
            "network_independence_verified":False,"primary_outage":"injected at resolver, not actual network outage",
            "scope":"real Android HTTPS backup outside TUN; independent TUN differential is a separate report"}
    def identity():
        dev.require_physical()
        if dev.installed_apk_hash(PKG)!=APK:raise ValueError("APK CI616 différent : aucune action effectuée.")
    try:
        identity()
        dev.adb("shell","run-as",PKG,"id")
        for label,description in (("wifi","Wi-Fi uniquement"),("mobile","Données mobiles uniquement")):
            if input("Sélectionne "+description+", garde la cyberprotection active, puis tape OUI : ").strip()!="OUI":
                raise ValueError("Recette interrompue par l'opérateur.")
            identity()
            previous=stat_token(dev.adb)
            started=dev.adb("shell","am","start","-W","-n",PKG+"/fr.bloquepub.app.DohRecipeActivity")
            if "Status: ok" not in started or "Warning:" in started or "Error:" in started:
                raise ValueError("Activité de recette non démarrée.")
            print("Tests DNS en cours (jusqu'à 5 minutes)...",flush=True)
            report=fresh_report(dev.adb,previous)
            identity()
            passed=verdict(report)
            result["networks"].append({"operator_declared_network":label,"status":"PASS" if passed else "INCONCLUSIVE_OR_FAILED",
                                       "recipe_report_sha256":hashlib.sha256(report.encode("utf-8")).hexdigest(),
                                       "fixed_checks":{m:report.splitlines().count(m)==1 for m in MARKERS}})
            if not passed:raise ValueError("Réponse DNS ou scénario de secours non conforme.")
        result["status"]="PROVIDER_ROUTING_PHYSICAL_INJECTED_PASS"
    except (ValueError,RuntimeError,OSError,EOFError,KeyboardInterrupt,subprocess.SubprocessError) as e:
        print("Recette incomplète ou refusée :", str(e) if isinstance(e,(ValueError,RuntimeError)) else type(e).__name__)
    finally:
        with output.open("x",encoding="utf-8") as f:json.dump(result,f,indent=2,ensure_ascii=False)
        print("Rapport :",output)
        print("Vérifie que la cyberprotection reste active. Aucun accord de publication.")
    return 0 if result["status"]=="PROVIDER_ROUTING_PHYSICAL_INJECTED_PASS" else 1

if __name__=="__main__":raise SystemExit(main())
