#!/usr/bin/env python3
"""Offline review of CI669 exact physical evidence; never a release gate waiver."""
import argparse, hashlib, json, math, re, statistics
from pathlib import Path
APK='a72622c85f3c072e310d284a79d8ac08b7f33bab59d6343e71a1212bea3782e1'
PROBE='3515c846851cc28b2ab2cdfdc9faa3680175f9df7b8c070db5dfb0fb8a7b573e'
PINS={
 'performance':'a481510742fb4cd4b0edc72bb2aa79776b216cc0fa35d2a459fff29608e7f9e9',
 'reboot_failure':'e85fd078db84a8c19b4b01b3c48baf7746031fe1928003b3adf66470d891d7e4',
 'reboot':'a39f73aece731dd1186e9e951a0f5172afaf393736894170c0e46f34ba7fa608',
 'postboot':'81ad5ef8f6bfea4cf04ac86d701026d4e4f903af04b7fcc79732b7c7edcd6671'}
SCHEMAS={'performance':'pepouz-ci669-perf-resume-v1','reboot_failure':'pepouz-ci669-vpn-owner-recovery-v1',
         'reboot':'pepouz-ci669-vpn-owner-recovery-v1','postboot':'pepouz-ci669-postboot-protected-v1'}
EXPECTED={(s,t,n) for s in ('10.231.0.2','fd42:4250::2') for t in ('TCP','UDP') for n in ('example.com','malware.testcategory.com','googleads.g.doubleclick.net')}
def require(ok,reason):
    if not ok:raise ValueError(reason)
def unique(pairs):
    r={}
    for k,v in pairs:
        require(k not in r,'duplicate JSON key')
        r[k]=v
    return r
def load(path,key):
    with path.open('rb') as f:raw=f.read(131073)
    require(0<len(raw)<=131072,'report size')
    require(hashlib.sha256(raw).hexdigest()==PINS[key],'report bytes differ: '+key)
    return json.loads(raw,object_pairs_hook=unique)
def number(v):return type(v) in (int,float) and math.isfinite(v)
def common(x,k):
    require(x['schema']==SCHEMAS[k] and x['apk_sha256']==APK,'schema or candidate mismatch')
    require(x['operational_approval'] is False and x['publication_authorized'] is False,'authorization mismatch')
def active(x):
    require(x['vpn_owner_observation'] is True and x['vpn_network_count']==1,'VPN not confirmed')
    require(x['manager']=={'reason':'CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT','verified':True},'manager unconfirmed')
    require(number(x['uptime_seconds']) and x['uptime_seconds']>=0,'uptime')
def review(p,fail,b,post):
    for k,x in [('performance',p),('reboot_failure',fail),('reboot',b),('postboot',post)]:common(x,k)
    require(p['status']=='OBSERVATIONS_COLLECTED' and p['installed_identity_verified'] is True and p['no_dns_repeated'] is True,'performance incomplete')
    require(len(p['observations'])==2,'two phases required')
    rows={}
    for phase,threshold,x in zip(('foreground','background-vpn'),(100,75),p['observations']):
        require(x['phase']==phase and x['status']=='COMPLETE' and x['process_continuity_at_samples'] is True,'phase incomplete')
        require(x['operator_declared_phase'] is True and x['phase_independently_verified'] is False,'phase evidence scope')
        samples=x['pss_kib']
        require(len(samples)==5 and all(type(v) is int and v>0 for v in samples),'PSS invalid')
        median=statistics.median(samples)
        require(median<threshold*1024 and x['median_kib']==median and x['max_kib']==max(samples) and x['admission_mib']==threshold and x['median_below_admission'] is True,'PSS admission mismatch')
        rows[phase]={'median_mib':round(median/1024,3),'max_mib':round(max(samples)/1024,3),'threshold_mib':threshold}
    require(fail['status']=='REBOOT_RECOVERY_UNCONFIRMED' and fail['reboot_observed'] is True and fail['after']['vpn_network_count']==0,'prior failed reboot not preserved')
    active(fail['before'])
    require(b['status']=='REPORTED_REBOOT_RECOVERY_OBSERVED' and b['reboot_observed'] is True and b['operator_declared_no_manual_app_launch'] is True,'reboot incomplete')
    active(b['before']);active(b['after'])
    require(b['before']['uptime_seconds']>b['after']['uptime_seconds'],'reboot not observed')
    require(post['status']=='POSTBOOT_PROTECTED_SMOKE_PASS' and post['probe_sha256']==PROBE and re.fullmatch('[a-f0-9]{32}',post['nonce']),'probe mismatch')
    active(post['before']);active(post['after'])
    require(post['before']['android_always_on_matches_candidate'] is True and post['after']['android_always_on_matches_candidate'] is True,'always-on not confirmed')
    require(b['after']['uptime_seconds']<=post['before']['uptime_seconds']<=post['after']['uptime_seconds'],'uptime sequence')
    records=post['records']
    require(len(records)==12 and {(r['server'],r['transport'],r['name']) for r in records}==EXPECTED,'DNS combinations mismatch')
    require(all(type(r['latency_us']) is int and 0<=r['latency_us']<=120000000 for r in records),'DNS latency invalid')
    return {'schema':'pepouz-ci669-consolidated-physical-review-v1','apk_sha256':APK,'input_report_sha256':PINS,
        'status':'REPORTED_PHYSICAL_POSTBOOT_AND_PSS_PASS','pss':rows,'prior_reboot_failure_preserved':True,
        'reboot_always_on_confirmed_at_postboot':True,'postboot_checks':12,
        'postboot_latency_median_ms':statistics.median(r['latency_us'] for r in records)/1000,
        'postboot_latency_max_ms':max(r['latency_us'] for r in records)/1000,
        'operational_approval':False,'publication_authorized':False,
        'remaining':['24h endurance and comparative battery (deferred, not waived)','incremental DNS overhead','production distribution review and explicit approval','multi-device coverage and future signed filter renewal'],
        'scope':'Operator-reported exact artifact, fixed cases and endpoint observations; no retrospective attribution, universal coverage, or continuous VPN claim; initial 24 DNS checks and signature report supplied as chat JSON separately'}
def main():
    a=argparse.ArgumentParser(description=__doc__)
    for k in PINS:a.add_argument('--'+k.replace('_','-'),type=Path,required=True)
    a.add_argument('--output',type=Path,required=True);args=a.parse_args()
    try:
        r=review(*(load(getattr(args,k),k) for k in PINS))
        with args.output.open('x',encoding='utf-8') as f:json.dump(r,f,indent=2,sort_keys=True)
    except (OSError,ValueError,TypeError,KeyError) as e:a.exit(1,'Review refused: '+str(e)+'\n')
    print(r['status'])
if __name__=='__main__':main()
