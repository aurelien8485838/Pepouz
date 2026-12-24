#!/usr/bin/env python3
"""Secondary provider wire DoH transport smoke; never infer blocking from failure."""
import argparse, base64, hashlib, json, pathlib, struct, time, urllib.request, unittest, subprocess

ENDPOINT = 'https://doh.cleanbrowsing.org/doh/security-filter/'
NAMES = ('example.com','www.iana.org','malware.testcategory.com','test-malware.testpanw.com')
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def question(name, qtype):
    return struct.pack('!HHHHHH',0,0x0100,1,0,0,0)+b''.join(bytes([len(s)])+s.encode('ascii') for s in name.split('.'))+b'\0'+struct.pack('!HH',qtype,1)

def classify(raw,q):
    if len(raw)<len(q) or len(raw)>65535: raise ValueError('bad length')
    ident,flags,qd,an,ns,ar=struct.unpack_from('!HHHHHH',raw)
    if ident!=0 or not flags&0x8000 or flags&0x7800 or flags&0x0200 or qd!=1 or raw[12:len(q)].lower()!=q[12:].lower():
        raise ValueError('invalid envelope')
    return {'rcode':flags&15,'answer_count':an,'authority_count':ns,'additional_count':ar,
            'transport':'response_received','classification':'not_assessed'}

def request(name,qtype,endpoint=ENDPOINT,post=False):
    q=question(name,qtype)
    url=endpoint+'?dns='+base64.urlsafe_b64encode(q).rstrip(b'=').decode('ascii')
    if post: url=endpoint
    row={'name':name,'qtype':qtype,'endpoint':endpoint,'method':'POST' if post else 'GET'}
    started=time.monotonic()
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        req=urllib.request.Request(url,data=q if post else None,headers={'Accept':'application/dns-message','Content-Type':'application/dns-message','User-Agent':'Pepouz-J2-probe/1.0'})
        if endpoint in ('https://protective.joindns4.eu/dns-query','https://unfiltered.joindns4.eu/dns-query'):
            # HTTP/2 negotiation; default certificate validation, no redirect, no proxy.
            result=subprocess.run(['curl','-q','--http2','--proto','=https','--noproxy','*','--connect-timeout','4','--max-time','8','--max-filesize','65535','--fail','--silent','--show-error','--header','Accept: application/dns-message','--write-out','\n%{http_code} %{content_type} %{http_version}',*(['--header','Content-Type: application/dns-message','--data-binary','@-'] if post else []),url],input=q if post else None,capture_output=True,timeout=10)
            if result.returncode:
                raise ValueError('curl transport failure: '+result.stderr.decode('utf-8','replace')[:150])
            raw,sep,meta=result.stdout.rpartition(b'\n')
            if not sep or meta.split()!=[b'200',b'application/dns-message',b'2']:
                raise ValueError('unexpected HTTP/2 envelope')
            row['http_version']='2'
        else:
            with opener.open(req,timeout=8) as resp:
                if resp.status!=200 or resp.headers.get_content_type()!='application/dns-message': raise ValueError('unexpected HTTP envelope')
                raw=resp.read(65536)
        row.update(classify(raw,q),sha256=hashlib.sha256(raw).hexdigest(),wire_base64=base64.b64encode(raw).decode('ascii'))
    except (OSError,ValueError,subprocess.TimeoutExpired) as exc: row.update(transport='error',detail=str(exc)[:200])
    row['elapsed_ms']=round((time.monotonic()-started)*1000)
    return row

class Tests(unittest.TestCase):
    def test_envelope(self):
        q=question('example.com',1)
        raw=q[:2]+b'\x81\x80'+q[4:]
        self.assertEqual(classify(raw,q)['rcode'],0)
        for bad in (q,raw[:-1],b'\x01'+raw[1:],raw[:2]+b'\x83\x80'+raw[4:]):
            with self.assertRaises(ValueError): classify(bad,q)

def cert_test_names():
    # Only the documented NASK demonstration zone, never operational phishing hosts.
    url='https://hole.cert.pl/domains/v2/domains.txt'
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(url,timeout=10) as response:
        if response.status!=200: raise ValueError('CERT HTTP status')
        raw=response.read(32*1024*1024+1)
    if len(raw)>32*1024*1024: raise ValueError('CERT list too large')
    suffix='.blocked-site-hole-cert.pl'
    names=sorted({n for line in raw.decode('utf-8-sig').splitlines()
        for n in [line.strip().lower().rstrip('.')]
        if n.endswith(suffix) and len(n)<=253 and all(
            0<len(label)<=63 and label.isascii() and
            label[0]!='-' and label[-1]!='-' and
            all(c.isalnum() or c=='-' for c in label) for label in n.split('.'))})
    return names[:3],hashlib.sha256(raw).hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--self-test',action='store_true');p.add_argument('--authorize-network',action='store_true');p.add_argument('--output',type=pathlib.Path)
    a=p.parse_args()
    if a.self_test: return int(not unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful())
    if not a.authorize_network or not a.output: p.error('explicit network consent and output required')
    rows=[request(n,t) for n in NAMES for t in (1,28)]
    ok=all(r['transport']=='response_received' for r in rows)
    reference=[request(n,t,'https://cloudflare-dns.com/dns-query') for n in NAMES for t in (1,28)]
    eu_names=(*NAMES,'test.joindns4.eu')
    eu=[request(n,t,'https://protective.joindns4.eu/dns-query') for n in eu_names for t in (1,28)]
    eu_control=[request(n,t,'https://unfiltered.joindns4.eu/dns-query') for n in eu_names for t in (1,28)]
    cert={}
    try:
        names,digest=cert_test_names()
        cert={'source_sha256':digest,'names':names,'results':[
            request(n,t,endpoint) for n in names for t in (1,28)
            for endpoint in ('https://protective.joindns4.eu/dns-query','https://unfiltered.joindns4.eu/dns-query')],
            'qualification':'manual_review_required'}
    except (OSError,ValueError) as exc:
        cert={'qualification':'not_demonstrated','error':str(exc)[:200]}
    post_rows=[request(n,t,endpoint,post=True) for endpoint in ('https://security.cloudflare-dns.com/dns-query','https://protective.joindns4.eu/dns-query','https://unfiltered.joindns4.eu/dns-query') for n in ('example.com','www.iana.org') for t in (1,28)]
    report={'post_transport':post_rows,'post_transport_pass':all(r['transport']=='response_received' and r['rcode']==0 and r['answer_count']>0 for r in post_rows),'cert_test':cert,'endpoint':ENDPOINT,'transport_smoke':ok,'functional_blocking_qualified':False,'rows':rows,'reference':reference,'dns4eu_candidate':eu,'dns4eu_control':eu_control,'dns4eu_qualified':False,'test_domain_documentation':'https://docs.paloaltonetworks.com/dns-security/administration/configure-dns-security/dns-security-test-domains','limitations':'Third-party test names are not guaranteed to be recognized by CleanBrowsing. Negative answers alone are not proof of policy blocking.'}
    with a.output.open('x') as out: json.dump(report,out,indent=2)
    print(json.dumps(report,ensure_ascii=True))
    return int(not ok)
if __name__=='__main__': raise SystemExit(main())
