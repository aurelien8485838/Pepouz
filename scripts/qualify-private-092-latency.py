#!/usr/bin/env python3
"""Paired DNS path observations on fixed benign domains, while VPN remains active."""
import argparse, datetime, importlib.util, json, math, pathlib, re, secrets, statistics, subprocess, time
ROOT=pathlib.Path(__file__).resolve().parent
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+'.py'))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load('qualify-private-candidate')
APK='c8536c0ce0acf0077157d7940bc7d87d26fd1a691a6f341df7518b231876b81c'
PROBE='fr.bloquepub.app.experimental.test'
# CI730 artifact 17382537042, ZIP digest verified independently.
PROBE_SHA='3d336078a1047a6b68ab44da30ec96d19179065be37565b1b60b6a5bec338657'
ACTIVITY=PROBE+'/fr.bloquepub.app.DnsLatencyProbeActivity'
CASES=[(round,server,transport,name,qtype) for round in range(2)
       for server in ('10.231.0.2','fd42:4250::2') for transport in ('UDP','TCP')
       for name in ('example.com','example.net') for qtype in (1,28)]
def need(ok,reason):m.need(ok,reason)
def decode(log,nonce):
    """Fail closed on duplicate, malformed, missing, reordered or failed rows."""
    need(re.fullmatch('[a-f0-9]{32}',nonce) is not None,'NONCE_INVALID')
    prefix='LAT '+nonce+' ';rows=[];markers=[]
    for line in log.splitlines():
        p=re.fullmatch(r'I/PepouzLatencyProbe\(\s*\d+\): (.*)',line)
        if not p or not p[1].startswith(prefix):continue
        row=p[1][len(prefix):];markers.append(row)
        need(row!='FAIL','PROBE_FAILED')
        if row=='COMPLETE':continue
        a=re.fullmatch(r'(\d{1,2}) ([01]) (\S+) (UDP|TCP) (\S+) (1|28) (DT|TD) (\d{1,9}) (\d{1,9})',row)
        need(a is not None,'PROBE_ROW_INVALID')
        i,round,server,transport,name,qtype,order,tun,direct=a.groups();i=int(i);round=int(round)
        need(i==len(rows) and i<len(CASES) and CASES[i]==(round,server,transport,name,int(qtype)),'PROBE_CASE_MISMATCH')
        need(order==('DT' if (i+round)%2==0 else 'TD'),'PROBE_ORDER_MISMATCH')
        tun,direct=int(tun),int(direct)
        need(0<=tun<=120000000 and 0<=direct<=120000000,'PROBE_DURATION_INVALID')
        rows.append(dict(index=i,round=round,virtual_server=server,transport=transport,name=name,qtype=int(qtype),order=order,tunnel_us=tun,reference_us=direct))
    if 'COMPLETE' not in markers:return None
    need(len(rows)==len(CASES) and len(markers)==len(CASES)+1 and markers[-1]=='COMPLETE','PROBE_INCOMPLETE')
    return rows
def stats(values):
    ordered=sorted(values)
    return dict(count=len(ordered),median_ms=statistics.median(ordered)/1000,p95_ms=ordered[math.ceil(.95*len(ordered))-1]/1000,
                min_ms=ordered[0]/1000,max_ms=ordered[-1]/1000)
def summarize(rows):
    results={}
    for label,subset in [('overall',rows)]+[(s+'-'+t,[r for r in rows if r['virtual_server']==s and r['transport']==t]) for s in ('10.231.0.2','fd42:4250::2') for t in ('UDP','TCP')]:
        results[label]={'protected_path':stats([r['tunnel_us'] for r in subset]),
                        'direct_protective_reference':stats([r['reference_us'] for r in subset]),
                        'paired_difference':stats([r['tunnel_us']-r['reference_us'] for r in subset])}
    return results
def review(data,probe_pin):
    """Verify exported report structure and recompute statistics, not operator claims."""
    need(probe_pin==PROBE_SHA,'PROBE_PIN_INVALID')
    expected={'schema':'pepouz-private-092-latency-v1','apk_sha256':APK,'probe_sha256':probe_pin,
              'reference':'Cloudflare Security DoH POST','status':'PAIRED_PATH_OBSERVATIONS_ONLY',
              'publication_authorized':False,'operational_approval':False,'incremental_dns_overhead_verified':False,
              'threshold_evaluated':False,'operator_declared_network':True}
    need(all(type(data.get(k)) is type(v) and data[k]==v for k,v in expected.items()),'LATENCY_REPORT_IDENTITY')
    need(data['network'] in ('Wi-Fi','mobile') and 'error' not in data and 'failure_stage' not in data,'LATENCY_REPORT_SCOPE')
    nonce=data['nonce'];need(re.fullmatch('[a-f0-9]{32}',nonce) is not None,'NONCE_INVALID')
    rows=data['rows'];need(type(rows) is list and len(rows)==len(CASES),'PROBE_INCOMPLETE')
    for i,(row,case) in enumerate(zip(rows,CASES)):
        need(type(row['index']) is int and row['index']==i and type(row['round']) is int and type(row['qtype']) is int
             and tuple(row[k] for k in ('round','virtual_server','transport','name','qtype'))==case
             and row['order']==('DT' if (i+case[0])%2==0 else 'TD'),'PROBE_CASE_MISMATCH')
        need(all(type(row[k]) is int and 0<=row[k]<=120000000 for k in ('tunnel_us','reference_us')),'PROBE_DURATION_INVALID')
    for state in (data['before'],data['after']):
        need(state['vpn_owner_observation'] is True and type(state['vpn_network_count']) is int and state['vpn_network_count']==1
             and state['manager']['verified'] is True and state['manager']['reason']=='CURRENT_USER_ACTIVE_PACKAGE_SERVICE_AND_VPN_TRANSPORT',
             'VPN_NOT_CONFIRMED')
        need(type(state['uptime_seconds']) in (int,float) and math.isfinite(state['uptime_seconds']) and state['uptime_seconds']>=0,'INVALID_UPTIME')
    need(data['before']['uptime_seconds']<=data['after']['uptime_seconds'] and type(data['boot_id_compared']) is bool,'INVALID_TIMELINE')
    computed=summarize(rows);need(computed==data['summary'],'SUMMARY_MISMATCH')
    return {'network':data['network'],'probe_sha256':probe_pin,'paired_observations':len(rows),'summary':computed,
            'incremental_dns_overhead_verified':False,'threshold_evaluated':False}

def run(dev,owner,probe_pin,network,confirm=input,sleep=time.sleep,clock=time.monotonic):
    result=dict(schema='pepouz-private-092-latency-v1',apk_sha256=APK,probe_sha256=probe_pin,network=network,
        reference='Cloudflare Security DoH POST',status='INCOMPLETE_OR_FAIL',publication_authorized=False,operational_approval=False,
        incremental_dns_overhead_verified=False,threshold_evaluated=False,
        limitations=['reference may use system DNS for HTTPS hostname; both paths keep VPN active',
                     'actual TUN upstream provider and cache hits not independently observed',
                     'warm-up performed; cache and TLS reuse not equalized',
                     'network mode operator-declared; physical path continuity not independently proven',
                     'fixed benign cases; no representative efficacy or battery inference'])
    stage='CONSENT'
    try:
        need(network in ('Wi-Fi','mobile'),'NETWORK_INVALID')
        need(probe_pin==PROBE_SHA,'PROBE_PIN_INVALID')
        need(confirm('Telephone de test, deux protections actives, reseau '+network+' stable, accord pour 72 requetes DNS fixes dont 36 HTTPS vers Cloudflare Security, sans envoi de rapport ? OUI : ').strip().upper()=='OUI','CONSENT_NOT_GIVEN')
        result['operator_declared_network']=True
        stage='IDENTITY';user=m.bind_device(dev);need(dev.installed_apk_hash(PROBE)==probe_pin,'PROBE_APK_MISMATCH')
        before=m.observed(dev,lambda:m.snapshot(dev,owner,APK,user))
        nonce=secrets.token_hex(16);result['nonce']=nonce
        stage='MEASURE'
        dev.adb('shell','am','force-stop',PROBE)
        launched=dev.adb('shell','am','start','-W','-a','pepouz-latency-v1','--es','latency_nonce',nonce,'-n',ACTIVITY)
        need('Status: ok' in launched and 'Error:' not in launched,'PROBE_START_FAILED')
        pid=dev.adb('shell','pidof',PROBE);need(re.fullmatch('[1-9][0-9]*',pid) is not None,'PROBE_PID_UNAVAILABLE')
        rows=None;deadline=clock()+720
        while clock()<deadline:
            raw=dev.adb('logcat','-d','--pid='+pid,'-v','brief','-s','PepouzLatencyProbe:I')
            rows=decode(raw,nonce)
            if rows is not None:break
            sleep(3)
        need(rows is not None,'PROBE_TIMEOUT')
        stage='AFTER';after=m.observed(dev,lambda:m.snapshot(dev,owner,APK,user))
        need(dev.installed_apk_hash(PROBE)==probe_pin,'PROBE_APK_CHANGED')
        need(after['uptime_seconds']>=before['uptime_seconds'],'UPTIME_RESET')
        b,a=before.pop('boot_id',None),after.pop('boot_id',None)
        need(b is None or a is None or b==a,'BOOT_CHANGED')
        result.update(before=before,after=after,boot_id_compared=b is not None and a is not None,rows=rows,summary=summarize(rows),status='PAIRED_PATH_OBSERVATIONS_ONLY')
    except (m.Refused,RuntimeError,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,KeyboardInterrupt,EOFError) as e:
        result.update(failure_stage=stage,error=m.safe_error(e))
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--probe-sha256',default=PROBE_SHA)
    p.add_argument('--network',choices=('Wi-Fi','mobile'),required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    try:
        need(ROOT.parent not in a.output.resolve().parents,'OUTPUT_OUTSIDE_CHECKOUT_REQUIRED')
        with a.output.open('x',encoding='utf-8') as f:
            report=run(m.load('collect-j3-device'),m.load('qualify-private-vpn-owner'),a.probe_sha256,a.network)
            report['utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
            json.dump(report,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
        print(report['status'])
        print('Verifie que Pepouz reste active. Aucun changement de VPN par cet outil.')
        return 0 if report['status']=='PAIRED_PATH_OBSERVATIONS_ONLY' else 2
    except (m.Refused,OSError,ValueError) as e:p.exit(1,'Operation refusee: '+m.safe_error(e)+'\n')
if __name__=='__main__':raise SystemExit(main())
