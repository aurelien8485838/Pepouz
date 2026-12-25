#!/usr/bin/env python3
"""Operator-only signing of the independently pinned unsigned private candidate.
Never uploads, installs, publishes, or accepts passwords on the command line.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
CANDIDATES={'0.8.98':39,'0.8.99':40,'0.9.4':41,'0.9.5':42,'0.9.6':43,'0.9.7':44,'0.9.8':45,'0.9.9':46,'0.9.10':47,'0.9.11':48,'0.9.0':49,'0.9.1':50,'0.9.2':51,'0.9.3':52}
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def reason(error):
    """Name the refused step. Passwords only travel in the signer's environment,
    never in its command, so neither the command name nor these messages hold one."""
    if isinstance(error,subprocess.CalledProcessError):return f"{Path(str(error.cmd[0])).name}, code {error.returncode}"
    if isinstance(error,subprocess.TimeoutExpired):return f"{Path(str(error.cmd[0])).name}, trop long"
    if isinstance(error,FileNotFoundError):return "fichier absent : "+Path(str(error.filename or "inconnu")).name
    return str(error) if type(error) is ValueError else type(error).__name__

def sign(a, passwords=None):
    if os.environ.get('CI') or os.environ.get('GITHUB_ACTIONS') or os.environ.get('BP_KEYSTORE'):
        raise ValueError('local operator only; no CI or release environment')
    version=getattr(a,'candidate_version','0.8.98')
    if version not in CANDIDATES: raise ValueError('unsupported private candidate version')
    code=CANDIDATES[version]
    key=a.keystore.resolve();out=a.output.resolve()
    if not a.consent_local_signing or not key.is_file() or a.keystore.is_symlink() or ROOT in key.parents:
        raise ValueError('dedicated operator keystore outside checkout and explicit consent required')
    if out.exists() or not out.parent.is_dir() or ROOT in out.parents or out==ROOT:
        raise ValueError('new output directory outside checkout required')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',a.alias): raise ValueError('invalid key alias')
    if not re.fullmatch(r'[0-9a-f]{64}',a.cert_sha256) or not re.fullmatch(r'[0-9a-f]{64}',a.apk_sha256):
        raise ValueError('independently recorded SHA-256 pins required')
    verifier=load('verify-final-apk')
    handoff=getattr(a,'scoped_handoff',None);handoff_pin=getattr(a,'scoped_handoff_sha256',None)
    if (handoff is None)!=(handoff_pin is None):raise ValueError("independent scoped handoff pin required")
    scoped=None if handoff is None else (handoff,handoff_pin)
    verifier.scoped_report(version,code,scoped)
    payload=load('resign-j3-official-phone-apk').payload
    sdk=a.sdk.resolve()
    signer=sdk/'build-tools'/'35.0.0'/('apksigner.bat' if os.name=='nt' else 'apksigner')
    if not signer.is_file(): raise ValueError('SDK build-tools 35.0.0 required')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work=Path(tmp);source=work/'unsigned.apk';candidate=work/f'Pepouz-{version}-candidat-prive.apk'
        with a.apk.open('rb') as f:raw=f.read(5*1024*1024+1)
        if not 0<len(raw)<5*1024*1024 or verifier.digest(raw)!=a.apk_sha256:raise ValueError('unsigned APK identity mismatch')
        source.write_bytes(raw)
        verifier.inspect_unsigned(source,sdk,a.psl,version,code,a.apk_sha256,scoped=scoped)
        if passwords is None:
            passwords=(getpass.getpass('Mot de passe du keystore : '),
                       getpass.getpass('Mot de passe de la cle (entree si identique) : '))
        store,private=passwords
        if not store: raise ValueError('empty keystore password')
        # Only the local signer subprocess receives the two transient values.
        env=dict(os.environ,PEPOUZ_PRIVATE_STORE=store,PEPOUZ_PRIVATE_KEY=private or store)
        try:
            subprocess.run([str(signer),'sign','--ks',str(key),'--ks-key-alias',a.alias,
                '--ks-pass','env:PEPOUZ_PRIVATE_STORE','--key-pass','env:PEPOUZ_PRIVATE_KEY',
                '--v1-signing-enabled','false','--v2-signing-enabled','true','--v3-signing-enabled','true',
                '--out',str(candidate),str(source)],env=env,check=True,timeout=120)
        finally:
            env.pop('PEPOUZ_PRIVATE_STORE',None);env.pop('PEPOUZ_PRIVATE_KEY',None)
        if payload(source)!=payload(candidate): raise ValueError('APK payload changed during signing')
        pin=verifier.digest(candidate.read_bytes())
        report=verifier.verify(candidate,sdk,a.psl,version,code,a.cert_sha256,pin,scoped=scoped)
        report.update(source_unsigned_sha256=a.apk_sha256,payload_unchanged=True,private_candidate=True,operational_approval=False)
        out.mkdir()
        try:
            shutil.copyfile(candidate,out/candidate.name)
            (out/'verification.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        except BaseException:
            shutil.rmtree(out);raise
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('apk','sdk','psl','keystore','output'):p.add_argument('--'+name,type=Path,required=True)
    for name in ('apk-sha256','cert-sha256','alias'):p.add_argument('--'+name,required=True)
    p.add_argument('--consent-local-signing',action='store_true',required=True)
    p.add_argument('--candidate-version',choices=tuple(CANDIDATES),default='0.8.98')
    p.add_argument('--scoped-handoff',type=Path);p.add_argument('--scoped-handoff-sha256')
    a=p.parse_args()
    try:sign(a)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        p.exit(1,'Signature locale refusee ou interrompue ; aucun APK livre.\nRaison : '+reason(e)+'\n')
    print('Candidat prive signe et controle. Aucune publication.')
if __name__=='__main__':main()
