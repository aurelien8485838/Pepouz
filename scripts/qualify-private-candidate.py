#!/usr/bin/env python3
"""Version-bound private physical recipe. No install, VPN change, reboot or upload commands."""
import argparse, datetime, hashlib, importlib.util, json, pathlib, re, secrets, statistics, subprocess, tempfile, time, zipfile
ROOT=pathlib.Path(__file__).resolve().parent
PKG='fr.bloquepub.app'; VERSION='0.9.1'; CODE=38
CANDIDATES={'0.9.1':38,'0.9.2':39}
CERT='86e64eee08e3ba5995f2f0fe715cf6c5fd93129e7f12916c12af080dd581e0ed'
PROBE='fr.pepouz.recette'; PROBE_SHA='3515c846851cc28b2ab2cdfdc9faa3680175f9df7b8c070db5dfb0fb8a7b573e'
EXPECTED={(s,t,n) for s in ('10.231.0.2','fd42:4250::2') for t in ('TCP','UDP') for n in ('example.com','malware.testcategory.com','googleads.g.doubleclick.net')}
VISUAL={'home':'Accueil : titres, compteur et etat de protection corrects',
        'navigation':'Navigation Accueil, Activite et Reglages fonctionnelle',
        'accessibility':'Texte agrandi et navigation accessibles (aucun bouton masque)',
        'notifications':'Notification et bouclier de protection active coherents',
        'appearance':'Themes clair/sombre et logo conformes',
        'onboarding':'Premiere ouverture conforme si testee sur installation propre (sinon NON)'}
class Refused(ValueError):pass

def need(ok,code):
    if not ok:raise Refused(code)
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def unique(pairs):
    obj={}
    for key,value in pairs:
        need(key not in obj,'DUPLICATE_REPORT_KEY');obj[key]=value
    return obj
def read_bounded(p,limit):
    with p.open('rb') as f:raw=f.read(limit+1)
    need(0<len(raw)<=limit,'FILE_SIZE');return raw
def verify_local(a,verifier=None,payload=None):
    version=getattr(a,'candidate_version',VERSION)
    need(version in CANDIDATES,'UNSUPPORTED_CANDIDATE')
    code=CANDIDATES[version]
    verifier=verifier or load('verify-final-apk');payload=payload or load('resign-j3-official-phone-apk').payload
    need(re.fullmatch('[a-f0-9]{64}',a.expected_unsigned_sha256) is not None,'INDEPENDENT_UNSIGNED_PIN_REQUIRED')
    raw=read_bounded(a.verification,65536);r=json.loads(raw,object_pairs_hook=unique)
    need(isinstance(r,dict),'SIGNING_REPORT_FORMAT')
    expected={'schema':'pepouz-final-apk-binary-review-v1','source_unsigned_sha256':a.expected_unsigned_sha256,'version':version,'version_code':code,'package':PKG,'signer_sha256':CERT,'binary_checks':'passed','payload_unchanged':True,'private_candidate':True,'operational_approval':False,'publication_authorized':False,'runtime_qualification':False}
    for k,v in expected.items():need(type(r.get(k)) is type(v) and r[k]==v,'SIGNING_REPORT_MISMATCH')
    pin=r.get('apk_sha256');need(isinstance(pin,str) and re.fullmatch('[a-f0-9]{64}',pin) is not None,'SIGNED_PIN')
    with tempfile.TemporaryDirectory(prefix='pepouz-private-qual-') as d:
        unsigned=pathlib.Path(d)/'unsigned.apk';signed=pathlib.Path(d)/'signed.apk'
        for path,src,sha in ((unsigned,a.unsigned_apk,a.expected_unsigned_sha256),(signed,a.signed_apk,pin)):
            data=read_bounded(src,5*1024*1024-1);need(hashlib.sha256(data).hexdigest()==sha,'APK_BYTES_MISMATCH');path.write_bytes(data)
        first=verifier.inspect_unsigned(unsigned,a.sdk,a.psl,version,code,a.expected_unsigned_sha256)
        final=verifier.verify(signed,a.sdk,a.psl,version,code,CERT,pin)
        need(first['signed_ads']==final['signed_ads']==r['signed_ads'],'FILTER_IDENTITY_MISMATCH')
        need(payload(unsigned)==payload(signed),'SIGNED_PAYLOAD_CHANGED')
        need(all(type(r.get(k)) is type(v) and r[k]==v for k,v in final.items()),'VERIFICATION_REPORT_MISMATCH')
    return {'apk_sha256':pin,'source_unsigned_sha256':a.expected_unsigned_sha256,'signer_sha256':CERT,'version':version,'version_code':code,'local_binary_reverified':True,'signing_report_sha256':hashlib.sha256(raw).hexdigest()}

def bind_device(dev):
    # Freeze the selected transport. Never accept a replacement phone mid-session.
    raw=dev.adb;serial=raw('get-serialno')
    need(re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',serial) is not None and serial not in ('unknown','offline'),'DEVICE_UNAVAILABLE')
    dev.adb=lambda *a:raw('-s',serial,*a)
    dev.require_physical()
    user=dev.adb('shell','am','get-current-user');need(re.fullmatch(r'\d+',user) is not None,'CURRENT_USER_UNAVAILABLE')
    return user

def snapshot(dev,owner,pin,user):
    need(dev.adb('shell','am','get-current-user')==user,'ANDROID_USER_CHANGED')
    r=owner.sample(dev,pin)
    need(r['vpn_owner_observation'] is True,'VPN_OWNER_NOT_VERIFIED')
    need(dev.adb('shell','am','get-current-user')==user,'ANDROID_USER_CHANGED')
    try:r['always_on_matches_candidate']=dev.adb('shell','settings','--user','current','get','secure','always_on_vpn_app')==PKG
    except (RuntimeError,OSError,subprocess.SubprocessError):r['always_on_matches_candidate']=None
    return r

def verdict(log,nonce):
    prefix='H4 '+nonce+' h4-protected ';rows=[];markers=[]
    for line in log.splitlines():
        m=re.fullmatch(r'I/PepouzVpnProbe\(\s*\d+\): (.*)',line)
        if not m or not m[1].startswith(prefix):continue
        row=m[1][len(prefix):];markers.append(row)
        if row=='COMPLETE':continue
        r=re.fullmatch(r'PASS (\S+) (TCP|UDP) (\S+) (\d{1,9})',row)
        if not r or int(r[4])>120000000:return None
        rows.append(dict(server=r[1],transport=r[2],name=r[3],latency_us=int(r[4])))
    if len(rows)!=12 or len(markers)!=13 or markers[-1]!='COMPLETE' or {(r['server'],r['transport'],r['name']) for r in rows}!=EXPECTED:return None
    return rows

def smoke(dev,observe,row,nonce_factory=lambda:secrets.token_hex(16),sleep=time.sleep):
    row['before']=observe()
    need(dev.installed_apk_hash(PROBE)==PROBE_SHA,'PROBE_MISSING_OR_DIFFERENT')
    nonce=nonce_factory();need(re.fullmatch('[a-f0-9]{32}',nonce) is not None,'INVALID_NONCE');row['nonce']=nonce
    # Only the independently pinned test probe is ever started or stopped.
    dev.adb('shell','am','force-stop',PROBE)
    dev.adb('shell','am','start','-W','-a','h4-protected','--es','h4_nonce',nonce,'-n',PROBE+'/.VpnProbeActivity')
    pid=dev.adb('shell','pidof',PROBE);need(re.fullmatch('[1-9][0-9]*',pid) is not None,'PROBE_PROCESS_UNAVAILABLE')
    rows=None
    for _ in range(90):
        log=dev.adb('logcat','-d','--pid='+pid,'-v','brief','-s','PepouzVpnProbe:I');rows=verdict(log,nonce)
        if rows is not None or 'H4 '+nonce+' h4-protected FAIL' in log:break
        sleep(2)
    row['records']=rows;row['after']=observe()
    need(dev.installed_apk_hash(PROBE)==PROBE_SHA,'PROBE_CHANGED')
    row['status']='PASS' if rows is not None else 'INCOMPLETE_OR_FAIL'

def report_status(r):
    # Recompute the short verdict from evidence, not from recorded PASS booleans alone.
    # These are observed endpoints and operator declarations only, never admission.
    def active(x):return isinstance(x,dict) and x.get('vpn_owner_observation') is True
    try:
        version=r.get('version',VERSION);code=r.get('version_code',CODE)
        if type(code) is not int or CANDIDATES.get(version)!=code:return 'INCOMPLETE_OR_FAIL'
        if [x.get('network') for x in r['dns']]!=['Wi-Fi','mobile','postboot']:return 'INCOMPLETE_OR_FAIL'
        if len({x['nonce'] for x in r['dns']})!=3:return 'INCOMPLETE_OR_FAIL'
        for x in r['dns']:
            records=x['records']
            if (x.get('status')!='PASS' or not re.fullmatch('[a-f0-9]{32}',x['nonce']) or not active(x['before']) or not active(x['after']) or
                len(records)!=12 or {(v['server'],v['transport'],v['name']) for v in records}!=EXPECTED or
                not all(type(v['latency_us']) is int and 0<=v['latency_us']<=120000000 for v in records)):return 'INCOMPLETE_OR_FAIL'
        if any(x.get('operator_declared_network') is not True for x in r['dns'][:2]):return 'INCOMPLETE_OR_FAIL'
        if [x.get('phase') for x in r['memory']]!=['foreground','background-vpn']:return 'INCOMPLETE_OR_FAIL'
        for x,threshold in zip(r['memory'],(100,75)):
            obs=x['observations'];samples=obs['pss_kib']
            if (not active(x['before']) or not active(x['after']) or x.get('operator_declared_phase') is not True or
                x.get('phase_independently_verified') is not False or obs.get('version_code')!=code or obs.get('apk_sha256')!=r['apk_sha256'] or
                len(samples)!=5 or not all(type(v) is int and v>0 for v in samples) or obs['extended']['process_continuity_at_samples'] is not True or
                x.get('threshold_mib')!=threshold or statistics.median(samples)>=threshold*1024 or x.get('median_below_admission') is not True or
                x.get('median_mib')!=round(statistics.median(samples)/1024,3)):return 'INCOMPLETE_OR_FAIL'
        b=r['reboot']
        if (b.get('status')!='OBSERVED' or not active(b['before']) or not active(b['after']) or b.get('operator_declared_no_manual_app_launch') is not True or
            b['after']['uptime_seconds']>=b['before']['uptime_seconds'] or b['after']['always_on_matches_candidate'] is not True):return 'INCOMPLETE_OR_FAIL'
        if set(r['visual'])!=set(VISUAL) or not all(v is True for v in r['visual'].values()) or not active(r['final']):return 'INCOMPLETE_OR_FAIL'
    except (TypeError,KeyError,ValueError,AttributeError):return 'INCOMPLETE_OR_FAIL'
    return 'REPORTED_SHORT_RECIPE_PASS'

def recipe(dev,owner,identity,confirm=input):
    version=identity.get('version',VERSION);code=identity.get('version_code',CODE)
    need(type(code) is int and CANDIDATES.get(version)==code,'UNSUPPORTED_CANDIDATE')
    report={'schema':f'pepouz-private-{version}-physical-v2',**identity,'status':'INCOMPLETE_OR_FAIL','operational_approval':False,'publication_authorized':False,'probe_sha256':PROBE_SHA,'dns':[],'memory':[],'visual':{},'unverified':['24h endurance and comparative battery','incremental DNS overhead','multi-device compatibility','continuous VPN ownership','independent visual and network-mode verification']}
    yes=lambda prompt:confirm(prompt+' ? OUI : ').strip().upper()=='OUI'
    stage='CONSENT'
    try:
        need(yes('Telephone de test, candidat signe deja installe, les deux protections actives, diagnostic local sans envoi'),'CONSENT_NOT_GIVEN')
        stage='DEVICE';user=bind_device(dev);pin=identity['apk_sha256'];observe=lambda:snapshot(dev,owner,pin,user)
        report['initial']=observe()
        for network in ('Wi-Fi','mobile'):
            stage='DNS_'+network
            if not yes('Reseau '+network+' selectionne manuellement, deux protections actives, accord pour 12 requetes DNS fixes'):continue
            row={'network':network,'operator_declared_network':True,'status':'INCOMPLETE'};report['dns'].append(row);smoke(dev,observe,row)
        for phase,threshold,prompt in (('foreground',100,f'Pépouz {version} ouvert a l ecran, protections actives'),('background-vpn',75,'Accueil Android, Pépouz non ferme, protections actives')):
            stage='PSS_'+phase
            if not yes(prompt):continue
            row={'phase':phase,'operator_declared_phase':True,'phase_independently_verified':False,'before':observe()};report['memory'].append(row)
            result=dev.collect(PKG,5,10,pin,True)
            need(result['version_code']==code,'VERSION_CODE_MISMATCH')
            row['observations']=result;row['after']=observe();samples=result['pss_kib']
            need(len(samples)==5 and all(type(v) is int and v>0 for v in samples) and result['extended']['process_continuity_at_samples'] is True,'MEMORY_OBSERVATION_INVALID')
            row['median_mib']=round(statistics.median(samples)/1024,3);row['median_below_admission']=statistics.median(samples)<threshold*1024;row['threshold_mib']=threshold
        stage='VISUAL'
        for k,prompt in VISUAL.items():report['visual'][k]=yes(prompt)
        stage='REBOOT'
        if yes('Redemarrage MANUEL du telephone de test, aucune commande automatique'):
            r={'before':observe(),'status':'UNCONFIRMED'};report['reboot']=r
            if yes('Redemarre, deverrouille et attends 60 secondes sans ouvrir Pépouz. Pret'):
                r['after']=observe();r['operator_declared_no_manual_app_launch']=yes('Confirme aucune ouverture ni activation manuelle de Pépouz depuis le redemarrage')
                if r['after']['uptime_seconds']<r['before']['uptime_seconds'] and r['operator_declared_no_manual_app_launch'] and r['after']['always_on_matches_candidate'] is True:
                    r['status']='OBSERVED'
                    stage='DNS_POSTBOOT'
                    if yes('Les deux protections actives apres redemarrage, accord pour 12 requetes DNS fixes'):
                        row={'network':'postboot','status':'INCOMPLETE'};report['dns'].append(row);smoke(dev,observe,row)
        stage='FINAL';report['final']=observe();report['status']=report_status(report)
    except (Refused,RuntimeError,OSError,ValueError,subprocess.SubprocessError,KeyboardInterrupt,EOFError) as e:
        report['failure_stage']=stage;report['error']=str(e) if isinstance(e,Refused) else type(e).__name__
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('unsigned-apk','signed-apk','verification','sdk','psl'):p.add_argument('--'+name,type=pathlib.Path,required=True)
    p.add_argument('--expected-unsigned-sha256',required=True)
    p.add_argument('--candidate-version',choices=tuple(CANDIDATES),default=VERSION);a=p.parse_args()
    try:identity=verify_local(a)
    except (ValueError,RuntimeError,OSError,TypeError,KeyError,zipfile.BadZipFile,subprocess.SubprocessError) as e:p.exit(1,'Verification locale refusee : '+type(e).__name__+'\n')
    out=pathlib.Path.home()/'Pepouz-Rapports-Final';out.mkdir(exist_ok=True)
    dest=out/(f"Recette-{identity['version']}-"+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.json')
    r=recipe(load('collect-j3-device'),load('qualify-private-vpn-owner'),identity)
    with dest.open('x',encoding='utf-8') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('Rapport a transmettre :',dest);print('Etat :',r['status']);print('Verifie que la cyberprotection reste active. Aucune modification automatique du VPN.')
if __name__=='__main__':main()
