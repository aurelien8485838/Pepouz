#!/usr/bin/env python3
"""Read-only independent Android VPN manager observations for exact CI669 APK.
No DNS, settings, app starts, installation or reboot commands.
"""
import argparse, datetime, importlib.util, json, pathlib, re, subprocess, time
ROOT=pathlib.Path(__file__).resolve().parent
PKG='fr.bloquepub.app'
APK='a72622c85f3c072e310d284a79d8ac08b7f33bab59d6343e71a1212bea3782e1'
def load_device():
    s=importlib.util.spec_from_file_location('dev',ROOT/'collect-j3-device.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def parse_manager(text, user, package=PKG):
    # AOSP VpnManagerService.dump: VPNs: followed by user: prepared package,
    # then Vpn.dump current package, active type and capabilities.
    # History must never be treated as current evidence.
    head=re.search(r'(?m)^\s*VPNs:\s*$',text)
    if not head:return {'verified':None,'reason':'VPN_MANAGER_FORMAT_UNAVAILABLE'}
    lines=text[head.end():].splitlines()
    blocks=[]
    for i,line in enumerate(lines):
        match=re.fullmatch(r'([ \t]+)(\d+):\s+([^\s]+)\s*',line)
        if match:blocks.append((i,match))
    selected=[(i,m) for i,m in blocks if m[2]==user]
    if len(selected)!=1:return {'verified':None,'reason':'CURRENT_USER_BLOCK_AMBIGUOUS'}
    i,m=selected[0]
    block=[]
    for line in lines[i+1:]:
        if line.strip() and len(line)-len(line.lstrip())<=len(m[1]):break
        if 'most recent first' in line.lower():break
        block.append(line)
    body='\n'.join(block)
    names=re.findall(r'(?m)^\s*Active package name:\s*(\S+)\s*$',body)
    types=re.findall(r'(?m)^\s*Active vpn type:\s*(-?\d+)\s*$',body)
    caps=re.findall(r'(?m)^\s*NetworkCapabilities:\s*(.*)$',body)
    if len(names)!=1 or len(types)!=1 or len(caps)!=1 or names[0]!=m[3]:
        return {'verified':None,'reason':'CURRENT_FIELDS_AMBIGUOUS'}
    if types[0]=='-1':return {'verified':False,'reason':'NO_ACTIVE_VPN'}
    if names[0]!=package:return {'verified':False,'reason':'OTHER_ACTIVE_PACKAGE'}
    if types[0]!='1':return {'verified':False,'reason':'UNEXPECTED_VPN_TYPE'}
    transport=re.search(r'\bTransports?:\s*([A-Z_]+(?:[&|][A-Z_]+)*)',caps[0])
    if not transport or 'VPN' not in re.split(r'[&|]',transport[1]):
        return {'verified':None,'reason':'VPN_CAPABILITIES_UNCONFIRMED'}
    return {'verified':True,'reason':'CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT'}
def current_network_count(text):
    lines=[x for x in text.splitlines() if re.match(r'^\s*NetworkAgentInfo\s*\{',x)]
    count=0
    for line in lines:
        caps=re.search(r'\bnc\{([^}]+)\}',line)
        if not caps:continue
        t=re.search(r'\bTransports?:\s*([A-Z_]+(?:[&|][A-Z_]+)*)',caps[1])
        if t and 'VPN' in re.split(r'[&|]',t[1]):count+=1
    return count if lines else None
def sample(dev, expected_apk=APK):
    if not re.fullmatch(r"[0-9a-f]{64}",expected_apk):raise ValueError("INVALID_APK_PIN")
    dev.require_physical()
    if dev.installed_apk_hash(PKG)!=expected_apk:raise ValueError('EXACT_APK_MISMATCH')
    user=dev.adb('shell','am','get-current-user')
    if not re.fullmatch(r'\d+',user):raise ValueError('CURRENT_USER_UNAVAILABLE')
    result={'manager':{'verified':None,'reason':'DUMP_UNAVAILABLE'},'vpn_network_count':None}
    try:result['manager']=parse_manager(dev.adb('shell','dumpsys','vpn_management'),user)
    except (RuntimeError,OSError,subprocess.SubprocessError):pass
    try:result['vpn_network_count']=current_network_count(dev.adb('shell','dumpsys','connectivity','networks'))
    except (RuntimeError,OSError,subprocess.SubprocessError):pass
    uptime=dev.adb('shell','cat','/proc/uptime')
    if not re.fullmatch(r'\d+(?:\.\d+)?\s+\d+(?:\.\d+)?',uptime):raise ValueError('UPTIME_UNAVAILABLE')
    result['uptime_seconds']=float(uptime.split()[0])
    # Positive proof requires both independent system report views.
    v=result['manager']['verified']
    result['vpn_owner_observation']=False if v is False else (True if v is True and result['vpn_network_count']==1 else None)
    if dev.installed_apk_hash(PKG)!=expected_apk:raise ValueError('APK_CHANGED')
    return result
def run(dev,out,confirm=input):
    report={'schema':'pepouz-ci669-vpn-owner-recovery-v1','apk_sha256':APK,'status':'INCOMPLETE','operational_approval':False,'publication_authorized':False}
    try:
        if confirm('Telephone de test, accord pour controle Android local en lecture seule ? OUI : ').strip().upper()!='OUI':return report
        serial=dev.adb('get-serialno')
        if not serial or serial=='unknown':raise ValueError('DEVICE_ID_UNAVAILABLE')
        report['before']=sample(dev)
        print('Proprietaire VPN observe :',report['before']['vpn_owner_observation'])
        if report['before']['vpn_owner_observation'] is not True:
            report['status']='OWNER_UNCONFIRMED';return report
        report['status']='OWNER_OBSERVED'
        if confirm('Faire maintenant un redemarrage MANUEL du telephone de test (aucune commande automatique) ? OUI : ').strip().upper()!='OUI':return report
        if confirm('Redemarre, deverrouille Android, attends 60 secondes sans ouvrir Pepouz. Reconnecte USB si necessaire. Pret ? OUI : ').strip().upper()!='OUI':return report
        if dev.adb('get-serialno')!=serial:raise ValueError('DEVICE_CHANGED')
        report['after']=sample(dev)
        report['reboot_observed']=report['after']['uptime_seconds']<report['before']['uptime_seconds']
        report['operator_declared_no_manual_app_launch']=confirm('Confirme aucune ouverture ni activation manuelle de Pepouz apres redemarrage ? OUI : ').strip().upper()=='OUI'
        if report['reboot_observed'] and report['operator_declared_no_manual_app_launch'] and report['after']['vpn_owner_observation'] is True:
            report['status']='REPORTED_REBOOT_RECOVERY_OBSERVED'
        else:report['status']='REBOOT_RECOVERY_UNCONFIRMED'
        return report
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError,KeyboardInterrupt,EOFError) as e:
        report['error']=str(e) if isinstance(e,ValueError) else type(e).__name__
        report['status']='INCOMPLETE';return report
    finally:
        with out.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2,sort_keys=True)
        print('Rapport a transmettre :',out)
        print('Verifie les deux protections; si besoin reactive CI664 manuellement.')
def main():
    home=pathlib.Path.home()/'Pepouz-Rapports-Final';home.mkdir(exist_ok=True)
    out=home/('VPN-Reprise-CI669-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.json')
    result=run(load_device(),out)
    print(result['status'])
if __name__=='__main__':main()
