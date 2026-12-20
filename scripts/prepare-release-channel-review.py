#!/usr/bin/env python3
"""Offline rehearsal of the exact 0.9.2 private APK's distribution contract.

No upload, signing, install, API request, release draft, or release approval.
The simulated metadata must not be used as evidence of a published asset.
"""
import argparse, hashlib, importlib.util, json, os, pathlib, re, subprocess, tempfile, time, zipfile

ROOT=pathlib.Path(__file__).resolve().parent
BASE='https://github.com/aurelien8485838/Pepouze/releases/download/'
NAME='BloquePub.apk'
MAX_APK=5*1024*1024-1
CURRENT='0.9.1'
CURRENT_CODE=38
VERSION='0.9.2'
CODE=39
APK='c8536c0ce0acf0077157d7940bc7d87d26fd1a691a6f341df7518b231876b81c'
APK_BYTES=2391411
UNSIGNED='7470e4d367f36579fd0faf8d2cb9813f88fd343fe60dbfd29ecc2239da4ac232'
CERT='86e64eee08e3ba5995f2f0fe715cf6c5fd93129e7f12916c12af080dd581e0ed'
SIGNING='0335f4d68f17e2efb2581ea0e094a6952d339453a93839d66fb58b19e0703a0b'
EXPIRES=1798788048995

def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def bounded(p,limit):
    with p.open('rb') as f:raw=f.read(limit+1)
    need(0<len(raw)<=limit,'FILE_SIZE');return raw
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
    return d
def reject_constant(_):raise ValueError('NON_FINITE_JSON')
def parse(raw):
    x=json.loads(raw,object_pairs_hook=unique,parse_constant=reject_constant)
    need(type(x) is dict,'JSON_OBJECT_REQUIRED');return x
def exact(d,expected,code):
    need(all(type(d.get(k)) is type(v) and d[k]==v for k,v in expected.items()),code)
def parts(v):
    need(isinstance(v,str) and re.fullmatch(r'(?:0|[1-9][0-9]{0,9})\.(?:0|[1-9][0-9]{0,9})\.(?:0|[1-9][0-9]{0,9})',v) is not None,'VERSION_FORMAT')
    result=tuple(map(int,v.split('.')));need(all(x<=2147483647 for x in result),'VERSION_RANGE');return result
def signing(raw,now_ms=None,pin=SIGNING):
    need(sha(raw)==pin,'SIGNING_REPORT_PIN')
    r=parse(raw)
    exact(r,{'schema':'pepouz-final-apk-binary-review-v1','apk_sha256':APK,'apk_bytes':APK_BYTES,
             'source_unsigned_sha256':UNSIGNED,'signer_sha256':CERT,'package':'fr.bloquepub.app',
             'version':VERSION,'version_code':CODE,'binary_checks':'passed','payload_unchanged':True,
             'private_candidate':True,'operational_approval':False,'publication_authorized':False,
             'runtime_qualification':False},'SIGNING_REPORT_IDENTITY')
    exact(r['signed_ads'],{'sequence':3,'bytes':151444,'domains':6538,'expires_ms':EXPIRES,
          'body_sha256':'89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c',
          'der_sha256':'416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10'},'ADS_IDENTITY')
    if now_ms is None:now_ms=time.time_ns()//1000000
    need(type(now_ms) is int and 0<now_ms<EXPIRES,'ADS_EXPIRED_OR_CLOCK_INVALID')
    return r
def expected_metadata():
    return {'tag_name':'v'+VERSION,'draft':False,'prerelease':False,'assets':[{'name':NAME,'state':'uploaded',
                'browser_download_url':BASE+'v'+VERSION+'/'+NAME,'digest':'sha256:'+APK,'size':APK_BYTES}]}
def check_metadata(meta,version=VERSION,digest=APK,size=APK_BYTES,current=CURRENT,code=CODE,current_code=CURRENT_CODE):
    """Match the app's stable-release contract plus single-APK operator policy."""
    need(parts(version)>parts(current) and type(code) is int and type(current_code) is int and 0<current_code<code<=2100000000,'ANTI_ROLLBACK')
    need(type(size) is int and 0<size<=MAX_APK and re.fullmatch('[a-f0-9]{64}',digest) is not None,'APK_PIN')
    exact(meta,{'tag_name':'v'+version,'draft':False,'prerelease':False},'RELEASE_IDENTITY')
    assets=meta['assets'];need(type(assets) is list and 0<len(assets)<=32,'RELEASE_ASSETS')
    need(all(type(a) is dict and type(a.get('name')) is str for a in assets),'ASSET_FORMAT')
    apk=[a for a in assets if a['name'].lower().endswith('.apk')]
    need(len(apk)==1,'ONE_APK_REQUIRED')
    a=apk[0]
    exact(a,{'name':NAME,'state':'uploaded','browser_download_url':BASE+'v'+version+'/'+NAME,'size':size},'ASSET_IDENTITY')
    need(type(a.get('digest')) is str and re.fullmatch('sha256:[a-fA-F0-9]{64}',a['digest']) is not None
         and a['digest'][7:].lower()==digest,'ASSET_DIGEST')
    return {'version':version,'version_code':code,'asset_name':NAME,'asset_sha256':digest,'asset_bytes':size,
            'install_path':'/update/v'+version+'/'+digest+'/'+str(size)+'/'+NAME}
def check_release_lock(workflow):
    need(workflow.count('\n  release:\n')==1,'RELEASE_JOB')
    release=workflow.split('\n  release:\n',1)[1]
    need(re.search(r'^    if: \$\{\{ false \}\}\s*$',release,re.M) is not None,'RELEASE_UNLOCKED')
    need(re.search(r'^      contents: read\s*$',release,re.M) is not None,'RELEASE_PERMISSION')
    need(not re.search(r'(?im)^\s*.*(?:contents:\s*write|secrets\.|\buses:|\benv:|gh\s+release|apksigner|BP_KEYSTORE)',release),'RELEASE_JOB_UNSAFE')
    need(re.search(r'^          exit 1\s*$',release,re.M) is not None,'RELEASE_NOT_FAIL_CLOSED')
    need(not re.search(r'(?i)secrets\.BP_(?:KEY|STORE|KEYSTORE)|\bgh\s+release\s+(?:create|upload|edit)',workflow),'LEGACY_PUBLICATION_PATH')
def load_verifier():
    s=importlib.util.spec_from_file_location('verifier',ROOT/'verify-final-apk.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def check_binary(raw,sdk,verify=None):
    need(len(raw)==APK_BYTES and sha(raw)==APK,'APK_PIN')
    verify=verify or load_verifier()
    with tempfile.TemporaryDirectory(prefix='pepouz-channel-review-') as tmp:
        snapshot=pathlib.Path(tmp)/'candidate.apk';snapshot.write_bytes(raw)
        tools=sdk/'build-tools'/'35.0.0'
        def tool(n,*args):
            suffix=('.bat' if n=='apksigner' else '.exe') if os.name=='nt' else ''
            return subprocess.check_output([str(tools/(n+suffix)),*args],text=True,timeout=60)
        signature=tool('apksigner','verify','--verbose','--print-certs',str(snapshot))
        verify.identity(tool('aapt','dump','badging',str(snapshot)),tool('aapt','dump','xmltree',str(snapshot),'AndroidManifest.xml'),
                        signature,VERSION,CODE,CERT)
        tool('zipalign','-c','-P','16','4',str(snapshot))
        with zipfile.ZipFile(snapshot) as z:verify.contents(z)
def review(apk,report,sdk):
    raw=bounded(apk,MAX_APK);r=bounded(report,65536)
    signing(r);check_binary(raw,sdk)
    metadata=expected_metadata()
    return {'schema':'pepouz-private-092-channel-rehearsal-v1','status':'OFFLINE_CONTRACT_REHEARSAL_ONLY',
            'signing_report_sha256':sha(r),'apk_sha256':APK,'signer_sha256':CERT,
            'local_signature_and_binary_surface_reverified':True,'contract':check_metadata(metadata),
            'simulated_metadata_not_from_github':metadata,'live_release_verified':False,
            'operational_approval':False,'publication_authorized':False,
            'remaining':['physical in-app update delivery','live official release API and download',
                         'renewal, compatibility, endurance and final admission','separate approval and final binary pins']}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('apk','signing-report','sdk','output'):p.add_argument('--'+n,type=pathlib.Path,required=True)
    a=p.parse_args()
    try:
        need(ROOT.parent not in a.output.resolve().parents and not a.output.exists(),'NEW_OUTPUT_OUTSIDE_CHECKOUT_REQUIRED')
        result=review(a.apk,a.signing_report,a.sdk)
        with a.output.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
        print(result['status'])
    except (ValueError,TypeError,KeyError,OSError,zipfile.BadZipFile,subprocess.SubprocessError) as e:
        reason=str(e) if isinstance(e,ValueError) and re.fullmatch('[A-Z_]{1,80}',str(e)) else type(e).__name__
        p.exit(1,'Rehearsal refused: '+reason+'\n')
if __name__=='__main__':main()
