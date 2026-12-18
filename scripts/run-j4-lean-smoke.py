#!/usr/bin/env python3
"""Eight fixed DNS checks through a user-declared active lean VPN, no VPN changes."""
import argparse, importlib.util, json, re, secrets, subprocess, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
PACKAGE='fr.bloquepub.app.experimental.lean'
APK='3af6e42c82eb5c097312fbf2c69b1b030dc945784bbf526db5ed4518c0789d2e'
PROBE='fr.bloquepub.app.experimental.test'
PROBE_SHA='a7520dd31910311483731feab1a220ded5ee124af51f87490aab5f61077e35d0'
MODE='h4-protected'

def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def run(dev,h4,report,consent,nonce=None):
    if not consent or report.exists():raise ValueError('Consent and new report required')
    nonce=nonce or secrets.token_hex(16)
    if not re.fullmatch('[a-f0-9]{32}',nonce):raise ValueError('Invalid nonce')
    def identity():
        dev.require_physical()
        if dev.installed_apk_hash(PACKAGE)!=APK:raise ValueError('CI664 lean APK identity mismatch')
        try:probe_hash=dev.installed_apk_hash(PROBE)
        except RuntimeError as e:raise ValueError('Sonde CI639 absente ou inaccessible; ne rien desinstaller') from e
        if probe_hash!=PROBE_SHA:raise ValueError('Sonde CI639 differente; ne rien desinstaller')
        if not re.fullmatch('[1-9][0-9]*',dev.adb('shell','pidof',PACKAGE)):raise ValueError('Lean process unavailable')
    identity()
    result={'schema':'pepouz-j4-lean-smoke-v1','apk_sha256':APK,'probe_sha256':PROBE_SHA,'operator_declared_lean_vpn_active':True,'vpn_owner_independently_verified':False,'mode':MODE,'nonce':nonce,'status':'INCOMPLETE','records':None,'operational_approval':False,'publication_authorized':False,'diagnosis':None,'failure_stage':None}
    diagnostic=load('diagnose-j4-lean-smoke')
    stage='START_PROBE'
    try:
        h4.command('adb','shell','am','force-stop',PROBE)
        h4.command('adb','shell','am','start','-W','-a',MODE,'--es','h4_nonce',nonce,'-n',PROBE+'/fr.bloquepub.app.VpnProbeActivity')
        stage='PROBE_PID'
        pid=dev.adb('shell','pidof',PROBE)
        if not re.fullmatch('[1-9][0-9]*',pid):raise ValueError('Probe PID unavailable')
        stage='READ_PROBE_LOG'
        for _ in range(90):
            log=h4.command('adb','logcat','-d','--pid='+pid,'-v','brief','-s','PepouzVpnProbe:I').decode('utf-8','replace')
            result['diagnosis']=diagnostic.diagnose(log,nonce)
            rows=h4.verdict(log,nonce,MODE)
            if rows is not None:
                stage='RECHECK_IDENTITY'
                identity();result['records']=rows;result['status']='REPORTED_PROTECTED_SMOKE_PASS';break
            if 'H4 '+nonce+' '+MODE+' FAIL' in log or 'H4 '+nonce+' '+MODE+' COMPLETE' in log:break
            time.sleep(2)
        if result['status']=='INCOMPLETE':result['failure_stage']=stage
        return result
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyboardInterrupt):
        result['failure_stage']=stage
        raise
    finally:
        with report.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--consent',action='store_true',required=True);a=p.parse_args()
    try:r=run(load('collect-j3-device'),load('run-j3-h4-physical'),a.output,a.consent)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyboardInterrupt) as e:p.exit(1,'Controle interrompu : '+str(e)+'\n')
    print(r['status']);print('Rapport :',a.output);return 0 if r['status']=='REPORTED_PROTECTED_SMOKE_PASS' else 1
if __name__=='__main__':raise SystemExit(main())
