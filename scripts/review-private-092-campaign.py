#!/usr/bin/env python3
"""Offline review of candidate 0.9.2 reports. Never grants admission or sends data."""
import argparse, importlib.util, json, pathlib, re
ROOT=pathlib.Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+'.py'))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
r=load('review-private-092-evidence')
q=load('qualify-private-092-device')
lat=load('qualify-private-092-latency')
need=r.need

def exact(d,fields,code):
    need(all(type(d.get(k)) is type(v) and d[k]==v for k,v in fields.items()),code)

def state(d,old=False):
    exact(d,{'version':'0.9.1' if old else '0.9.2','version_code':38 if old else 39,
             'apk_sha256':q.OLD if old else q.NEW},'DEVICE_APK_IDENTITY')
    need(type(d['api']) is int and 26<=d['api']<=999 and d['abi'] in q.ABIS,'DEVICE_CLASS')
    return d['api'],d['abi']

def continuity(d):
    exact(d,{'uid_unchanged':True,'first_install_time_unchanged':True,'no_reboot_observed':True},'INSTALL_CONTINUITY')
    need(all(type(d[k]) is bool for k in ('data_inode_compared','boot_id_compared')),'CONTINUITY_FLAGS')
    return {k:d[k] for k in ('data_inode_compared','boot_id_compared')}

def dns(d,phase):
    exact(d,{'phase':phase,'network':'operator-current','status':'PASS'},'DEVICE_DNS_PHASE')
    need(type(d['boot_id_compared']) is bool,'DNS_BOOT_FLAG')
    # Reuse canonical strict 12-combination and VPN observation validation.
    return r.dns(d,'operator-current',require_network_declaration=False)

def review_device(d):
    exact(d,{'schema':'pepouz-private-092-device-v2','apk_sha256':q.NEW,
             'probe_sha256':q.m.PROBE_SHA,'operational_approval':False,'publication_authorized':False},'DEVICE_REPORT_IDENTITY')
    need('failure_stage' not in d and 'error' not in d,'DEVICE_FAILURE_REPORTED')
    mode=d['mode'];need(mode in ('upgrade','compatibility'),'DEVICE_MODE')
    api,abi=state(d['after'])
    need(state(d['final'])==(api,abi),'DEVICE_CLASS_CHANGED')
    last=continuity(d['final_continuity'])
    result={'mode':mode,'api':api,'abi':abi,'final_continuity':last}
    if mode=='upgrade':
        exact(d,{'status':'REPORTED_IN_PLACE_UPGRADE_PASS','operator_declared_no_manual_reactivation':True,
                 'operator_declared_data_continuity':True},'UPGRADE_DECLARATIONS')
        need(state(d['before'],True)==(api,abi),'DEVICE_CLASS_CHANGED')
        result['continuity']=continuity(d['continuity'])
        result['dns_before']=dns(d['dns_before'],'before')
        result['dns_after']=dns(d['dns_after'],'after')
        need(d['dns_before']['after']['uptime_seconds']<=d['dns_after']['before']['uptime_seconds'],'UPGRADE_DNS_TIMELINE')
        nonces=[d['dns_before']['nonce'],d['dns_after']['nonce']]
    else:
        exact(d,{'status':'REPORTED_DEVICE_COMPATIBILITY_PASS'},'COMPATIBILITY_STATUS')
        need(set(d['visual'])==set(q.m.VISUAL) and all(type(v) is bool for v in d['visual'].values())
             and all(v for k,v in d['visual'].items() if k!='onboarding'),'COMPATIBILITY_VISUAL')
        result['onboarding_operator_declared']=d['visual']['onboarding']
        result['dns_after']=dns(d['dns_after'],'compatibility')
        nonces=[d['dns_after']['nonce']]
    need(len(nonces)==len(set(nonces)),'DEVICE_NONCE_REUSE')
    return result,nonces

def campaign(first,post,signing,signing_sha,devices,latencies=(),latency_pin=None):
    need(signing_sha==r.SIGNING,'SIGNING_REPORT_BYTES_MISMATCH')
    exact(signing,{'apk_sha256':r.APK,'source_unsigned_sha256':r.UNSIGNED,'signer_sha256':r.m.CERT,
                   'binary_checks':'passed','payload_unchanged':True,'version':'0.9.2','version_code':39,
                   'private_candidate':True,'publication_authorized':False,'operational_approval':False},'SIGNING_REPORT_MISMATCH')
    primary=r.review(first,post)
    seen={x['nonce'] for x in first['dns']+post['dns']};reviewed=[];digests=set()
    for data,digest in devices:
        need(digest not in digests,'DUPLICATE_DEVICE_REPORT');digests.add(digest)
        item,nonces=review_device(data)
        need(not seen.intersection(nonces),'CAMPAIGN_NONCE_REUSE');seen.update(nonces)
        item['report_sha256']=digest;reviewed.append(item)
    need(len(latencies)<=2 and bool(latencies)==bool(latency_pin),'LATENCY_ARGUMENTS')
    measured=[];networks=set()
    for raw,digest in latencies:
        item=lat.review(raw,latency_pin)
        need(item['network'] not in networks and raw['nonce'] not in seen,'DUPLICATE_LATENCY_REPORT')
        networks.add(item['network']);seen.add(raw['nonce'])
        item['report_sha256']=digest;measured.append(item)
    return {'schema':'pepouz-private-092-campaign-review-v1','status':'REPORTED_EVIDENCE_REVIEW_ONLY',
            'apk_sha256':q.NEW,'operational_approval':False,'publication_authorized':False,
            'primary':primary,'device_reports':reviewed,'latency_path_observations':measured,
            'reported_upgrade_count':sum(x['mode']=='upgrade' for x in reviewed),
            'reported_compatibility_count':sum(x['mode']=='compatibility' for x in reviewed),
            'observed_api_abi_classes':sorted({(x['api'],x['abi']) for x in reviewed}),
            'remaining':['physical distinctness and representative device coverage not inferred from reports',
                         'live renewal in exact APK','incremental DNS overhead','24h endurance and comparative battery (deferred)',
                         'independent visual/network checks, continuous VPN ownership','final distribution and explicit authorization']}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('earlier','postboot','signing','output'):p.add_argument('--'+name,type=pathlib.Path,required=True)
    p.add_argument('--device',type=pathlib.Path,action='append',default=[])
    p.add_argument('--latency',type=pathlib.Path,action='append',default=[])
    p.add_argument('--latency-probe-sha256')
    a=p.parse_args()
    try:
        need(len(a.device)<=32,'DEVICE_REPORT_LIMIT')
        first,h1=r.read(a.earlier);post,h2=r.read(a.postboot);sig,h3=r.read(a.signing)
        if a.latency and a.latency_probe_sha256 is None:a.latency_probe_sha256=lat.PROBE_SHA
        need(len(a.latency)<=2 and bool(a.latency)==bool(a.latency_probe_sha256),'LATENCY_ARGUMENTS')
        result=campaign(first,post,sig,h3,[r.read(x) for x in a.device],
                        [r.read(x) for x in a.latency],a.latency_probe_sha256)
        result['input_sha256']={'earlier':h1,'postboot':h2,'signing':h3}
        with a.output.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
        print(result['status'])
    except (ValueError,TypeError,KeyError,OSError) as e:
        reason=str(e) if isinstance(e,ValueError) and re.fullmatch('[A-Z_]{1,80}',str(e)) else type(e).__name__
        p.exit(1,'Review refused: '+reason+'\n')
if __name__=='__main__':main()
