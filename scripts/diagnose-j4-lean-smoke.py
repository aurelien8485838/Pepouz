#!/usr/bin/env python3
"""Read only the fixed probe tag for the submitted nonce. Never export raw logs."""
import argparse, json, re, subprocess
from pathlib import Path
EXPECTED={(s,t,n) for s in ('10.231.0.2','fd42:4250::2') for t in ('TCP','UDP') for n in ('example.com','malware.testcategory.com')}
CATEGORIES=(('SocketTimeoutException','DNS_TIMEOUT'),('ConnectException','CONNECT_FAILED'),('NameNotFoundException','REFERENCE_PACKAGE_UNAVAILABLE'),('SecurityException','ANDROID_PERMISSION_OR_POLICY'),('unexpected DNS policy','DNS_POLICY_MISMATCH'),('invalid DNS response','INVALID_DNS_RESPONSE'),('expected local NXDOMAIN','LOCAL_BLOCK_MISMATCH'),('probe shares VPN owner UID','PROBE_UID_INVALID'),('IOException','OTHER_IO_ERROR'))

def diagnose(log,nonce):
    if not re.fullmatch('[a-f0-9]{32}',nonce):raise ValueError('Invalid nonce')
    prefix='H4 '+nonce+' h4-protected '
    entries=[]
    for line in log.splitlines():
        match=re.fullmatch(r'([IEW])/PepouzVpnProbe\(\s*(\d+)\): (.*)',line)
        if match:entries.append(match.groups())
    pids={pid for level,pid,msg in entries if level=='I' and msg.startswith(prefix)}
    result={'nonce':nonce,'status':'NO_MARKER','partial_passes':[],'failure_category':None}
    if len(pids)!=1:
        if pids:result['status']='AMBIGUOUS_PID'
        return result
    pid=next(iter(pids));seen=set();terminal=[];error_tail=[];after_fail=False;foreign=False
    for level,p,msg in entries:
        if p!=pid:continue
        if msg.startswith('H4 ') and not msg.startswith(prefix):
            if after_fail:break
            foreign=True;continue
        if level=='I' and msg.startswith(prefix):
            item=msg[len(prefix):];foreign=False
            if item in ('FAIL','COMPLETE'):
                terminal.append(item);after_fail=item=='FAIL';continue
            row=re.fullmatch(r'PASS (\S+) (TCP|UDP) (\S+) (\d+)',item)
            if not row or tuple(row.groups()[:3]) not in EXPECTED or tuple(row.groups()[:3]) in seen or int(row[4])>120000000:
                result['status']='INVALID_MARKER';return result
            s,t,n,us=row.groups();seen.add((s,t,n));result['partial_passes'].append({'server':s,'transport':t,'name':n,'latency_us':int(us)})
        elif after_fail and not foreign and level=='E' and len(error_tail)<20:
            error_tail.append(msg)
    if terminal==['FAIL']:
        result['status']='PROBE_FAIL';tail='\n'.join(error_tail);result['failure_category']=next((code for pattern,code in CATEGORIES if pattern in tail),'UNCLASSIFIED')
    elif terminal==['COMPLETE'] and seen==EXPECTED:result['status']='REPORTED_COMPLETE'
    elif terminal:result['status']='INVALID_TERMINAL'
    else:result['status']='PARTIAL_NO_TERMINAL'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--nonce',required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--consent',required=True,action='store_true');a=p.parse_args()
    if a.output.exists():p.error('new report required')
    if subprocess.check_output(['adb','get-state'],text=True,timeout=10).strip()!='device':p.error('one authorized phone required')
    log=subprocess.check_output(['adb','logcat','-d','-v','brief','-s','PepouzVpnProbe:I'],timeout=30).decode('utf-8','replace')
    out=diagnose(log,a.nonce);out.update(schema='pepouz-j4-lean-smoke-diagnosis-v1',operational_approval=False,publication_authorized=False,raw_log_exported=False)
    with a.output.open('x',encoding='utf-8') as f:json.dump(out,f,indent=2,sort_keys=True)
    print(out['status'],out['failure_category']);print('Rapport :',a.output)
if __name__=='__main__':main()
