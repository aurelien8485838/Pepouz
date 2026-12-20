#!/usr/bin/env python3
"""Consent-based upgrade/compatibility evidence on an already provisioned physical test phone.
No automatic installation, VPN modification, reboot, settings write or network upload.
"""
import argparse, datetime, hashlib, json, pathlib, re, subprocess
ROOT=pathlib.Path(__file__).resolve().parent
import importlib.util
spec=importlib.util.spec_from_file_location('recipe',ROOT/'qualify-private-candidate.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
OLD='f8d29b6218d14e57336bdd828b1b28df78b787d443641f6922bbf3800b01c279'
NEW='c8536c0ce0acf0077157d7940bc7d87d26fd1a691a6f341df7518b231876b81c'
ABIS={'arm64-v8a','armeabi-v7a','x86','x86_64'}
def check(ok,code):m.need(ok,code)
def exactly(pattern,text,code):
    values=re.findall(pattern,text,re.M)
    check(len(values)==1,code)
    return values[0]
def installation_fields(text,user):
    """Only parse exact current user and stable PackageManager fields. Never retain dump."""
    version=exactly(r'^\s*versionName=(0\.9\.[12])\s*$',text,'VERSION_NAME_UNAVAILABLE')
    code=int(exactly(r'^\s*versionCode=(\d+)\b[^\r\n]*$',text,'VERSION_CODE_UNAVAILABLE'))
    headers=list(re.finditer(r'(?m)^([ \t]*)User (\d+):([^\r\n]*)$',text))
    targets=[x for x in headers if x[2]==user]
    check(len(targets)==1,'USER_PACKAGE_STATE_UNAVAILABLE')
    start=targets[0];rest=text[start.end():].splitlines()
    section=[start[3]]
    for line in rest:
        if line.strip() and len(line)-len(line.lstrip())<=len(start[1]):break
        section.append(line)
    local='\n'.join(section)
    check(re.search(r'\binstalled=true\b',start[3]) is not None,'USER_PACKAGE_NOT_INSTALLED')
    # Modern Android stores firstInstallTime per user; old releases may expose one global date.
    times=re.findall(r'(?m)^\s*firstInstallTime=(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*$',local)
    if not times:
        check(len(headers)==1,'CURRENT_USER_INSTALL_TIME_UNAVAILABLE')
        times=re.findall(r'(?m)^\s*firstInstallTime=(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*$',text)
    check(len(times)==1,'INSTALL_TIME_UNAVAILABLE')
    inode=re.findall(r'\bceDataInode=(\d+)\b',start[3])
    check(len(inode)<=1,'DATA_INODE_AMBIGUOUS')
    return {'version':version,'code':code,'first_install':times[0],'inode':int(inode[0]) if inode and int(inode[0])>0 else None}
def device_class(dev):
    sdk=dev.adb('shell','getprop','ro.build.version.sdk')
    abi=dev.adb('shell','getprop','ro.product.cpu.abi')
    check(re.fullmatch(r'\d{2,3}',sdk) is not None and 26<=int(sdk)<=999,'UNSUPPORTED_SDK')
    check(abi in ABIS,'UNSUPPORTED_ABI')
    return {'api':int(sdk),'abi':abi}
def installed(dev,owner,user,pin,version,code):
    dev.require_physical()
    check(dev.adb('shell','am','get-current-user')==user,'ANDROID_USER_CHANGED')
    first=m.snapshot(dev,owner,pin,user)
    v=installation_fields(dev.adb('shell','dumpsys','package',m.PKG),user)
    check((v['version'],v['code'])==(version,code),'VERSION_MISMATCH')
    uid=exactly(r'^package:'+re.escape(m.PKG)+r'\s+uid:([1-9]\d*)\s*$',dev.adb('shell','pm','list','packages','-U','--user',user,m.PKG),'UID_UNAVAILABLE')
    check(dev.installed_apk_hash(m.PKG)==pin,'APK_CHANGED')
    check(dev.adb('shell','am','get-current-user')==user,'ANDROID_USER_CHANGED')
    v.update(uid=uid,device=device_class(dev),boot=m.boot_id(dev),uptime=first['uptime_seconds'])
    return v
def continuity(before,after):
    check(before['device']==after['device'],'DEVICE_CLASS_CHANGED')
    check(before['uid']==after['uid'],'PACKAGE_UID_CHANGED')
    check(before['first_install']==after['first_install'],'FIRST_INSTALL_TIME_CHANGED')
    check(after['uptime']>=before['uptime'],'UPTIME_RESET')
    if before['boot'] is not None and after['boot'] is not None:
        check(before['boot']==after['boot'],'BOOT_CHANGED')
    if before['inode'] is not None and after['inode'] is not None:
        check(before['inode']==after['inode'],'PACKAGE_DATA_INODE_CHANGED')
    return {'uid_unchanged':True,'first_install_time_unchanged':True,
            'data_inode_compared':before['inode'] is not None and after['inode'] is not None,
            'boot_id_compared':before['boot'] is not None and after['boot'] is not None,
            'no_reboot_observed':True}
def safe_state(v,pin):
    return {'version':v['version'],'version_code':v['code'],'apk_sha256':pin,'api':v['device']['api'],'abi':v['device']['abi']}
def probe(dev,owner,user,pin,label):
    row={'phase':label,'network':'operator-current','status':'INCOMPLETE'}
    m.smoke(dev,lambda:m.observed(dev,lambda:m.snapshot(dev,owner,pin,user)),row)
    check(row['status']=='PASS','DNS_PROBE_INCOMPLETE')
    before,after=row['before'],row['after']
    check(before['uptime_seconds']<=after['uptime_seconds'],'DNS_UPTIME_RESET')
    a,b=before.pop('boot_id',None),after.pop('boot_id',None)
    check(a is None or b is None or a==b,'DNS_BOOT_CHANGED')
    row['boot_id_compared']=a is not None and b is not None
    return row
def run(dev,owner,mode,confirm=input):
    report={'schema':'pepouz-private-092-device-v2','mode':mode,'status':'INCOMPLETE_OR_FAIL','apk_sha256':NEW,
            'probe_sha256':m.PROBE_SHA,'operational_approval':False,'publication_authorized':False,
            'remaining':['24h endurance and comparative battery','incremental DNS overhead','continuous VPN ownership','live signed-filter renewal','representative device coverage']}
    yes=lambda q:confirm(q+' ? OUI : ').strip().upper()=='OUI'
    stage='CONSENT'
    try:
        check(mode in ('upgrade','compatibility'),'MODE_INVALID')
        check(yes('Telephone de recette distinct si mise a niveau, aucune desinstallation ni retrogradation, accord pour diagnostic local et requetes DNS fixes'),'CONSENT_NOT_GIVEN')
        stage='DEVICE'
        user=m.bind_device(dev)
        if mode=='upgrade':
            before=installed(dev,owner,user,OLD,'0.9.1',38)
            report['before']=safe_state(before,OLD)
            stage='DNS_BEFORE'
            check(yes('0.9.1 protections actives, accord pour 12 requetes DNS fixes avant mise a niveau'),'PROBE_CONSENT_NOT_GIVEN')
            report['dns_before']=probe(dev,owner,user,OLD,'before')
            # Refresh install evidence immediately before giving instructions.
            pre=installed(dev,owner,user,OLD,'0.9.1',38)
            continuity(before,pre)
            stage='MANUAL_UPGRADE'
            check(yes('Avant installation note le compteur et les reglages. Pret a installer manuellement le candidat 0.9.2 par-dessus 0.9.1 sans effacer les donnees ni desinstaller'),'UPGRADE_NOT_AUTHORIZED')
            print('Installe maintenant le fichier APK 0.9.2 exact (adb install -r manuel). Ne lance pas Pepouz et ne modifie pas le VPN; attends la reprise.')
            check(yes('Installation terminee sans effacement, telephone deverrouille, protections reprises sans relance manuelle'),'UPGRADE_NOT_DECLARED')
            report['operator_declared_no_manual_reactivation']=True
            stage='AFTER_UPGRADE'
            after=installed(dev,owner,user,NEW,'0.9.2',39)
            report['after']=safe_state(after,NEW)
            report['continuity']=continuity(pre,after)
            stage='DNS_AFTER'
            check(yes('Accord pour 12 requetes DNS fixes apres mise a niveau'),'PROBE_CONSENT_NOT_GIVEN')
            report['dns_after']=probe(dev,owner,user,NEW,'after')
            check(report['dns_after']['nonce']!=report['dns_before']['nonce'],'PROBE_NONCE_REUSED')
            stage='VISUAL'
            check(yes('Ouvre maintenant Pepouz : compteur et reglages attendus conserves, affichage correct, deux protections actives'),'DATA_CONTINUITY_NOT_DECLARED')
            report['operator_declared_data_continuity']=True
            final=installed(dev,owner,user,NEW,'0.9.2',39)
            report['final_continuity']=continuity(after,final)
            report['final']=safe_state(final,NEW)
            report['status']='REPORTED_IN_PLACE_UPGRADE_PASS'
        else:
            stage='COMPATIBILITY'
            after=installed(dev,owner,user,NEW,'0.9.2',39)
            report['after']=safe_state(after,NEW)
            check(yes('Deux protections actives, accord pour 12 requetes DNS fixes sur cet appareil'),'PROBE_CONSENT_NOT_GIVEN')
            report['dns_after']=probe(dev,owner,user,NEW,'compatibility')
            stage='VISUAL'
            report['visual']={}
            for key,question in m.VISUAL.items():
                if key=='onboarding':
                    # Compatibility can use clean install or upgrade. Mark untested rather than infer.
                    report['visual'][key]=yes(question)
                else:
                    report['visual'][key]=yes(question)
            check(all(report['visual'][k] for k in m.VISUAL if k!='onboarding'),'VISUAL_DECLARATION_INCOMPLETE')
            final=installed(dev,owner,user,NEW,'0.9.2',39)
            report['final_continuity']=continuity(after,final)
            report['final']=safe_state(final,NEW)
            report['status']='REPORTED_DEVICE_COMPATIBILITY_PASS'
    except (m.Refused,RuntimeError,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,KeyboardInterrupt,EOFError) as e:
        report['failure_stage']=stage;report['error']=m.safe_error(e)
    return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=('upgrade','compatibility'),required=True)
    p.add_argument('--new-apk',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    try:
        check(hashlib.sha256(m.read_bounded(a.new_apk,5*1024*1024-1)).hexdigest()==NEW,'LOCAL_APK_MISMATCH')
        with a.output.open('x',encoding='utf-8') as f:
            report=run(m.load('collect-j3-device'),m.load('qualify-private-vpn-owner'),a.mode)
            report['utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
            json.dump(report,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
        print(report['status'])
        if 'error' in report:print(report['failure_stage'],report['error'])
        return 0 if report['status'].startswith('REPORTED_') else 2
    except (m.Refused,OSError,ValueError,TypeError,KeyError) as e:
        p.exit(1,'Operation refusee: '+m.safe_error(e)+'\n')
if __name__=='__main__':raise SystemExit(main())
