#!/usr/bin/env python3
"""Prepare a private Windows read-only measurement pack for the exact lean APK.
No APK installation, VPN switching, network probes or release authorization.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

ROOT=Path(__file__).resolve().parents[1]
PACKAGE='fr.bloquepub.app.experimental.lean'


def verify(apk, report):
    with Path(report).open('rb') as f: raw=f.read(65537)
    if len(raw)>65536: raise ValueError('Oversized verification report')
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError('Duplicate verification field')
            d[k]=v
        return d
    r=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(r,dict) or r.get('schema')!='pepouz-j3-preview-apk-verification-v1' or r.get('package')!=PACKAGE or r.get('lean_qualification') is not True or r.get('publication_authorized') is not False or any(r.get(k) is not True for k in ('asset_identity_verified','apk_signature_verified','apk_alignment_verified')):
        raise ValueError('Expected privately verified lean APK')
    if not re.fullmatch(r'[0-9a-f]{64}',str(r.get('apk_sha256',''))) or not re.fullmatch(r'[0-9a-f]{40}',str(r.get('checkout_commit',''))):
        raise ValueError('Missing candidate identity')
    with Path(apk).open('rb') as f: data=f.read(5*1024*1024+1)
    if not 0<len(data)<5*1024*1024 or hashlib.sha256(data).hexdigest()!=r['apk_sha256']:
        raise ValueError('APK differs from reviewed candidate')
    return r['apk_sha256'],r['checkout_commit']


RUNNER='''"""Read-only field observations. Never installs or changes the VPN."""
import datetime, json, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
APK={apk!r}
COMMIT={commit!r}
PACKAGE={package!r}
def main():
    if input("Telephone de test connecte, Test allege actif, accord pour les mesures locales ? OUI : ").strip().upper()!="OUI":return 1
    target=Path.home()/"Pepouz-Rapports-H4";target.mkdir(exist_ok=True)
    tag=datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    results=[];output=target/("Performances-LEAN-"+tag+".json")
    try:
        for phase,instruction in (("foreground","Ouvre l'accueil de Pepouz Test allege, VPN actif."),("background-vpn","Retourne a l'accueil Android, sans fermer Pepouz ni arreter le VPN.")):
            print(instruction)
            if input("Tape OUI quand c'est fait : ").strip().upper()!="OUI":break
            print("Stabilisation 30 secondes, puis 5 mesures toutes les 10 secondes.",flush=True);time.sleep(30)
            raw=target/("PSS-LEAN-"+tag+"-"+phase+".json")
            subprocess.run([sys.executable,str(ROOT/"collect-j3-device.py"),"--package",PACKAGE,"--consent","--extended","--samples","5","--interval","10","--phase",phase,"--apk-sha256",APK,"--output",str(raw)],check=True)
            results.append(json.loads(raw.read_text(encoding="utf-8")))
    except (subprocess.SubprocessError,OSError,ValueError,KeyboardInterrupt,EOFError) as e:
        print("Mesure interrompue : "+type(e).__name__)
    finally:
        with output.open("x",encoding="utf-8") as f:json.dump({{"schema":"pepouz-physical-performance-v1","apk_sha256":APK,"checkout_commit":COMMIT,"status":"OBSERVATIONS_ONLY" if len(results)==2 else "INCOMPLETE","observations":results,"operational_approval":False,"battery_qualification":False}},f,indent=2)
        print("Rapport a transmettre :",output)
        print("Verifie que la cyberprotection reste active.")
    return 0 if len(results)==2 else 1
if __name__=="__main__":raise SystemExit(main())
'''

CMD='@echo off\r\ncd /d "%~dp0"\r\nwhere py.exe >nul 2>nul\r\nif errorlevel 1 goto python\r\npy -3 mesurer.py\r\ngoto fin\r\n:python\r\npython mesurer.py\r\n:fin\r\necho.\r\npause\r\n'
README='''PEPOUZ' - mesures physiques du candidat Test allégé
Le pack ne contient pas l'APK. Installer manuellement le candidat privé déjà vérifié, sans supprimer CI658. Android n'autorise qu'un VPN actif à la fois : basculer manuellement, vérifier la protection et ne jamais maintenir une protection arrêtée pour les besoins de la mesure. Ne pas utiliser si la protection ne peut pas être maintenue.
Extraire toute l'archive, brancher le téléphone en USB, lancer RECETTE-PERFORMANCES.cmd. Une seule session d'environ 3 minutes, sans centre de tests. Aucun changement de configuration, aucune installation, aucun AAPT ni test DNS.
Rapport à transmettre : %USERPROFILE%\\Pepouz-Rapports-H4\\Performances-LEAN-*.json
Les relevés de batterie USB sont indicatifs seulement ; aucun verdict énergétique ou opérationnel.
'''

def create(apk, report, output):
    pin,commit=verify(apk,report)
    runner=RUNNER.format(apk=pin,commit=commit,package=PACKAGE)
    compile(runner,'mesurer.py','exec')
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('Pepouz-Performances/mesurer.py',runner)
        z.writestr('Pepouz-Performances/RECETTE-PERFORMANCES.cmd',CMD)
        z.writestr('Pepouz-Performances/LISEZ-MOI.txt',README)
        z.write(ROOT/'scripts/collect-j3-device.py','Pepouz-Performances/collect-j3-device.py')
    return pin

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('apk','verification','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();print('Lean recipe prepared for '+create(a.apk,a.verification,a.output))
