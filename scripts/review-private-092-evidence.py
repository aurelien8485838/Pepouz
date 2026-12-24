#!/usr/bin/env python3
"""Offline review of separate 0.9.2 operator reports; no admission or network."""
import argparse, hashlib, importlib.util, json, math, pathlib, re, statistics
ROOT=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('recipe',ROOT/'qualify-private-candidate.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
APK='c8536c0ce0acf0077157d7940bc7d87d26fd1a691a6f341df7518b231876b81c'
UNSIGNED='7470e4d367f36579fd0faf8d2cb9813f88fd343fe60dbfd29ecc2239da4ac232'
SIGNING='0335f4d68f17e2efb2581ea0e094a6952d339453a93839d66fb58b19e0703a0b'
def need(ok,reason):
    if not ok:raise ValueError(reason)
def read(path):
    raw=m.read_bounded(path,131072)
    def reject(s):raise ValueError('NON_FINITE_JSON')
    return json.loads(raw,object_pairs_hook=m.unique,parse_constant=reject),hashlib.sha256(raw).hexdigest()
def active(x):
    need(x['vpn_owner_observation'] is True and type(x['vpn_network_count']) is int and x['vpn_network_count']==1,'VPN_NOT_CONFIRMED')
    need(x['manager']=={'reason':'CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT','verified':True} and x['manager']['verified'] is True,'VPN_MANAGER_UNCONFIRMED')
    need(type(x['uptime_seconds']) in (int,float) and math.isfinite(x['uptime_seconds']) and x['uptime_seconds']>=0,'INVALID_UPTIME')
    if x.get('boot_id') is not None:
        need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',x['boot_id']) is not None,'INVALID_BOOT_ID')
def common(x,schema):
    expected={'schema':schema,'apk_sha256':APK,'source_unsigned_sha256':UNSIGNED,'signer_sha256':m.CERT,
              'signing_report_sha256':SIGNING,'probe_sha256':m.PROBE_SHA,'version':'0.9.2','version_code':39,
              'local_binary_reverified':True,'operational_approval':False,'publication_authorized':False}
    need(all(type(x.get(k)) is type(v) and x[k]==v for k,v in expected.items()),'CANDIDATE_IDENTITY_MISMATCH')
def dns(row,network,*,require_network_declaration=True):
    active(row['before']);active(row['after'])
    need(row['network']==network and row['status']=='PASS' and re.fullmatch('[a-f0-9]{32}',row['nonce']) is not None,'DNS_ROW_INVALID')
    need(row['before']['uptime_seconds']<=row['after']['uptime_seconds'],'DNS_UPTIME_ORDER')
    if network!='postboot' and require_network_declaration:need(row['operator_declared_network'] is True,'NETWORK_NOT_DECLARED')
    records=row['records']
    need(len(records)==12 and {(r['server'],r['transport'],r['name']) for r in records}==m.EXPECTED,'DNS_COMBINATIONS')
    need(all(type(r['latency_us']) is int and 0<=r['latency_us']<=120000000 for r in records),'DNS_LATENCY_INVALID')
    vals=[r['latency_us'] for r in records]
    return {'checks':len(vals),'median_ms':statistics.median(vals)/1000,'max_ms':max(vals)/1000}
def memory(row,phase,threshold):
    active(row['before']);active(row['after'])
    need(row['before']['uptime_seconds']<=row['after']['uptime_seconds'],'MEMORY_UPTIME_ORDER')
    need(row['phase']==phase and row['operator_declared_phase'] is True and row['phase_independently_verified'] is False,'PHASE_SCOPE')
    o=row['observations'];vals=o['pss_kib']
    need(o['apk_sha256']==APK and type(o['version_code']) is int and o['version_code']==39,'MEMORY_IDENTITY')
    need(len(vals)==5 and all(type(v) is int and v>0 for v in vals) and o['extended']['process_continuity_at_samples'] is True,'PSS_SAMPLES')
    med=statistics.median(vals)/1024
    need(row['threshold_mib']==threshold and med<threshold and row['median_below_admission'] is True and row['median_mib']==round(med,3),'PSS_THRESHOLD')
    return {'median_mib':round(med,3),'max_mib':round(max(vals)/1024,3),'threshold_mib':threshold}
def review(first,post):
    common(first,'pepouz-private-0.9.2-physical-v2');common(post,'pepouz-private-0.9.2-physical-v3')
    need(first['status']=='INCOMPLETE_OR_FAIL' and first['failure_stage']=='REBOOT','EARLIER_FAILURE_NOT_PRESERVED')
    need(post['scope']=='postboot-only' and post['status']=='REPORTED_POSTBOOT_DNS_PASS','POSTBOOT_SCOPE')
    need(len(first['dns'])==2 and len(post['dns'])==1 and len(first['memory'])==2,'REPORT_COUNTS')
    need(post['memory']==[] and post['visual']=={},'POSTBOOT_EXTRA_EVIDENCE')
    need(set(first['visual'])==set(m.VISUAL) and all(v is True for v in first['visual'].values()),'VISUAL_DECLARATIONS')
    active(first['initial']);active(post['initial']);active(post['final'])
    b=post['reboot'];active(b['before']);active(b['after'])
    need(m.good_reboot(b),'REBOOT_NOT_OBSERVED')
    need(m.postboot_status(post)=='REPORTED_POSTBOOT_DNS_PASS','POSTBOOT_VERDICT_REJECTED')
    need(post['initial']['uptime_seconds']<=b['before']['uptime_seconds'],'PREBOOT_UPTIME')
    need(post['initial']['boot_id']==b['before']['boot_id'],'PREBOOT_BOOT_ID')
    for x in (post['initial'],b['before'],b['after'],post['dns'][0]['before'],post['dns'][0]['after'],post['final']):
        need(x.get('boot_id') is not None,'BOOT_ID_REQUIRED_FOR_THIS_REVIEW');active(x)
    need(b['after']['boot_id']!=b['before']['boot_id'],'BOOT_ID_UNCHANGED')
    rows=first['dns']+post['dns']
    need(len({r['nonce'] for r in rows})==3,'NONCE_REUSE')
    latency={n:dns(r,n) for r,n in zip(rows,('Wi-Fi','mobile','postboot'))}
    pss={phase:memory(row,phase,limit) for row,phase,limit in zip(first['memory'],('foreground','background-vpn'),(100,75))}
    timeline=[first['initial']]+[r[k] for r in first['dns']+first['memory'] for k in ('before','after')]
    need([v['uptime_seconds'] for v in timeline]==sorted(v['uptime_seconds'] for v in timeline),'EARLIER_TIMELINE')
    return {'schema':'pepouz-private-092-complementary-review-v1','apk_sha256':APK,'version':'0.9.2','version_code':39,
            'status':'REPORTED_COMPLEMENTARY_EVIDENCE_PASS','dns_checks':36,'dns_observed_latency':latency,'pss':pss,
            'vpn_active_observed_at_uptime_seconds':b['after']['uptime_seconds'],'earlier_reboot_failure_preserved':True,
            'visual_operator_declared':True,'operational_approval':False,'publication_authorized':False,
            'unverified':['24h endurance and comparative battery (deferred)','incremental DNS overhead','multi-device and upgrade',
              'continuous VPN ownership','independent visual and network-mode verification','live filter renewal in exact APK','independent provider qualification/current CI'],
            'scope':'Separate reports, fixed cases and endpoint observations; no device continuity between sessions or security efficacy claim.'}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('earlier','postboot','signing','output'):p.add_argument('--'+name,type=pathlib.Path,required=True)
    a=p.parse_args()
    try:
        first,h1=read(a.earlier);post,h2=read(a.postboot);sig,h3=read(a.signing)
        need(h3==SIGNING,'SIGNING_REPORT_BYTES_MISMATCH')
        need(sig['apk_sha256']==APK and sig['source_unsigned_sha256']==UNSIGNED and sig['signer_sha256']==m.CERT and sig['binary_checks']=='passed' and sig['payload_unchanged'] is True and sig['version']=='0.9.2' and type(sig['version_code']) is int and sig['version_code']==39 and sig['private_candidate'] is True and sig['publication_authorized'] is False and sig['operational_approval'] is False,'SIGNING_REPORT_MISMATCH')
        result=review(first,post);result['input_sha256']={'earlier':h1,'postboot':h2,'signing':h3}
        with a.output.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
    except (ValueError,TypeError,KeyError,OSError) as e:
        reason=str(e) if isinstance(e,ValueError) and re.fullmatch('[A-Z_]{1,80}',str(e)) else type(e).__name__
        p.exit(1,'Review refused: '+reason+'\n')
    print(result['status'])
if __name__=='__main__':main()
