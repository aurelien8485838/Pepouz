#!/usr/bin/env python3
"""Stage a private, unsigned production-identity candidate in a disposable source copy.

No changes to the development checkout, signing, installation or publication.
G3 input may come from the already reviewed local qualification APK or the fixed
public qualification endpoint. Both routes require independent G3 pins and PSL.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CI664 = '3af6e42c82eb5c097312fbf2c69b1b030dc945784bbf526db5ed4518c0789d2e'
# 0.8.98 and 0.8.99 only exist in tests: the former profile without a scoped handoff. Every real version needs one.
VERSION, CODE = '0.8.98', 39
CANDIDATES = {'0.8.98':39,'0.8.99':40,'0.9.6':43,'0.9.7':44,'0.9.8':45,'0.9.9':46,'0.9.10':47,'0.9.11':48,'0.9.0':49,'0.9.1':50,'0.9.2':51,'0.9.3':52,'0.9.4':53,'0.9.5':54}
JAVA = Path('app/src/main/java/fr/pepouz/app')
ASSETS = Path('app/src/main/assets')
NATIVE = ('arm64-v8a','armeabi-v7a','x86','x86_64')

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/f'{name}.py')
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

# The public half of the threat-list key, committed once the owner has created it. Without it the threat list does not exist.
THREATS = ROOT/'docs/codex/anchors/threats-public.der'
THREATS_ASSET = 'signed-security-public.der'

def threats_declaration(boot):
    """Add the independent threat list and the automatic advertising route to the reviewed configuration."""
    end = '"https://pepouze-filters.pages.dev/signed-advertising-mandate.txt");'
    site = '"https://pepouz-listes.pages.dev/'
    added = ('.withThreats(new Profile("pepouz-menaces",\n'
             f'            {site}menaces.txt", {site}menaces-manifeste.txt",\n'
             '            "'+hashlib.sha256(THREATS.read_bytes()).hexdigest()+'"))\n'
             f'            .withAutomaticAdvertising({site}pubs.txt", {site}pubs-manifeste.txt", {site}pubs-mandat.txt");')
    return replace_once(boot,end,end[:-1]+added)

def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('reviewed source decision has changed: '+old[:100])
    return text.replace(old, new)

def source_overlay(source, candidate_version=VERSION, *, scoped_report=None):
    """Return all transformed texts first; no partial source edits on mismatch."""
    if candidate_version not in CANDIDATES or ((not candidate_version.startswith('0.8.'))!=(scoped_report is not None)): raise ValueError('unsupported private candidate version or profile')
    paths = [Path('app/build.gradle'), JAVA/'SignedFeedBootstrap.java', JAVA/'H4Admission.java',
             Path('app/src/main/res/values/strings.xml')]
    gradle, bootstrap, admission, strings = [(source/p).read_text(encoding='utf-8') for p in paths]
    # Replace the entire experimental Gradle wrapper only in this isolated copy.
    # Preserve the reviewed toolchain and exact release hardening configuration.
    for marker in ("applicationId 'fr.pepouz.app.experimental'", "versionCode 38",
                   "versionName '0.9.1-experimental'", "minSdk 26", "targetSdk 35",
                   'minifyEnabled true','shrinkResources true','verifyTcpLibraries'):
        if marker not in gradle: raise ValueError('reviewed Gradle configuration changed: '+marker)
    gradle = '''apply plugin: 'com.android.application'
// Private candidate only. Deliberately unsigned; no production credential accepted by Gradle.
if (providers.gradleProperty('pepouzPrivateProduction').orNull != 'true' || System.getenv('BP_KEYSTORE')) {
    throw new GradleException('Explicit private unsigned candidate required; no release credentials')
}
android {
    namespace 'fr.pepouz.app'
    compileSdk 35
    defaultConfig {
        applicationId 'fr.pepouz.app'
        minSdk 26
        targetSdk 35
        versionCode 38
        versionName '0.9.1'
        manifestPlaceholders = [appLabel: '@string/app_name']
    }
    buildFeatures { buildConfig true }
    compileOptions { sourceCompatibility JavaVersion.VERSION_17; targetCompatibility JavaVersion.VERSION_17 }
    buildTypes {
        release {
            debuggable false
            buildConfigField 'boolean', 'LEAN_QUALIFICATION', 'false'
            buildConfigField 'boolean', 'VPN_RECIPE_ROUTE', 'false'
            buildConfigField 'String', 'RECIPE_REPOSITORY', '""'
            minifyEnabled true
            shrinkResources true
            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
        }
    }
}
androidComponents {
    beforeVariants(selector().withBuildType('debug')) { variant -> variant.enable = false }
}
def verifyTcpLibraries = tasks.register('verifyTcpLibraries') {
    doLast {
        ['arm64-v8a','armeabi-v7a','x86','x86_64'].each { abi ->
            if (!file("src/main/jniLibs/${abi}/libpepouz_tcp.so").isFile())
                throw new GradleException("Missing native library: ${abi}")
        }
    }
}
tasks.matching { it.name == 'preReleaseBuild' }.configureEach { dependsOn verifyTcpLibraries }
'''
    gradle = replace_once(gradle,"versionCode 38",f"versionCode {CANDIDATES[candidate_version]}")
    gradle = replace_once(gradle,"versionName '0.9.1'",f"versionName '{candidate_version}'")
    if scoped_report is not None:
        boot=replace_once(bootstrap,'static final Configuration APPROVED = null;',load('scoped-ads-handoff').declaration(scoped_report))
        if THREATS.is_file(): boot=threats_declaration(boot)
    else:
        boot = replace_once(bootstrap,'static final Configuration APPROVED = null;',
            '''// Private candidate trust only, approved for qualification on 2026-12-18.
        static final Configuration APPROVED = new Configuration(null, new Profile("adaway",
                "https://pepouze-filters.pages.dev/signed-advertising-domains.txt",
                "https://pepouze-filters.pages.dev/signed-advertising-manifest.txt",
                "416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10"));''')
    admission = replace_once(admission,'static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&',
        '''// The owner authorizes these two reviewed providers in this isolated candidate only.
    private static final boolean PRIVATE_CANDIDATE_REVIEWED = true;
    static final boolean APPROVED_ROUTE = (RELEASE_REVIEWED || PRIVATE_CANDIDATE_REVIEWED) &&''')
    # The shared maintenance copy is now neutral in both builds. Verify its
    # exact reviewed wording without rewriting it or weakening the overlay gate.
    maintenance_copy = '<string name="retry_filters">Les filtres n’ont pas été mis à jour. Pépouz’ réessaiera tout seul.</string>'
    strings = replace_once(strings,maintenance_copy,maintenance_copy)
    return dict(zip(paths,(gradle,boot,admission,strings)))

def g3_inputs(psl, work, lean=None, local_bundle=None):
    """Verify fresh exact bytes, independent RSA signature, PSL, and attribution."""
    final = load('verify-final-apk')
    if lean is not None:
        with lean.open('rb') as f: raw=f.read(5*1024*1024+1)
        if final.digest(raw)!=CI664: raise ValueError('expected exact CI664')
        snapshot=work/'qualification.apk'; snapshot.write_bytes(raw)
        load('check-tcp-apk').check(snapshot)
        with zipfile.ZipFile(snapshot) as z:
            files={name:z.read('assets/'+name) for name in final.G3}
    else:
        stage = load('stage-j3-phone-preview')
        fetch = load('probe-security-host').fetch
        if local_bundle is not None:
            # Operator export; no arbitrary URL or extraction to filesystem.
            with zipfile.ZipFile(local_bundle) as z:
                if len(z.namelist())!=len(set(z.namelist())): raise ValueError('duplicate operator archive entry')
                sizes={n:z.getinfo('G3/hosting/public/'+n).file_size for n in
                       ('signed-advertising-manifest.txt','signed-advertising-domains.txt','ATTRIBUTION.txt','PEPOUZE-CHANGES.txt')}
                if any(not 0<x<=4194304 for x in sizes.values()): raise ValueError('invalid operator input size')
                data={n:z.read('G3/hosting/public/'+n) for n in sizes}
            fetch=lambda url,limit:data[url.rsplit('/',1)[1]]
        load('prepare-j3-official-phone-test').pinned_inputs(work,stage.OFFICIAL_PINS,stage.OFFICIAL_GENERATIONS,fetch,3)
        public=ROOT/'docs/codex/anchors/ads-public.pem'
        der=subprocess.check_output(['openssl','pkey','-pubin','-in',str(public),'-outform','DER'],timeout=15)
        files={n:(work/n).read_bytes() for n in ('signed-advertising-manifest.txt','signed-advertising-domains.txt')}
        files['signed-advertising-public.der']=der
        files['ADS-ATTRIBUTION.txt']=(work/'ATTRIBUTION.txt').read_bytes()+b'\n'+(work/'PEPOUZE-CHANGES.txt').read_bytes()
    if any(final.digest(files[n])!=pin for n,pin in final.G3.items()): raise ValueError('G3 reviewed asset mismatch')
    for n,raw in files.items(): (work/n).write_bytes(raw)
    verified=load('verify-filter-bundle').verify_ads_only(
        (work/'signed-advertising-manifest.txt',work/'signed-advertising-domains.txt',
         ROOT/'docs/codex/anchors/ads-public.pem','adaway',2,final.KEY,final.G3['signed-advertising-domains.txt']),
        psl,final.PSL,time.time_ns()//1000000)['advertising']
    if verified['sequence']!=3 or verified['der_sha256']!=final.G3['signed-advertising-public.der']:
        raise ValueError('G3 review failed')
    return files,verified

def stage(source, psl, *, lean=None, local_bundle=None, allow_network=False, candidate_version=VERSION, scoped_dir=None, scoped_pin=None):
    source=source.resolve()
    if source==ROOT or ROOT in source.parents or (source/'.git').exists() or not (source/'AGENTS.md').is_file():
        raise ValueError('require a separate disposable source export without .git')
    if (scoped_dir is None)!=(scoped_pin is None): raise ValueError("independent scoped handoff pin required")
    if sum((lean is not None,local_bundle is not None,allow_network,scoped_dir is not None))!=1: raise ValueError('choose exactly one reviewed input route')
    if os.environ.get('BP_KEYSTORE'): raise ValueError('no production credentials')
    if any(p.is_symlink() for p in source.rglob('*')): raise ValueError('no symlinks in candidate source')
    reviewed=None
    if scoped_dir is not None:
        v2=load('scoped-ads-handoff')
        reviewed=v2.load_report(scoped_dir/'handoff.json',scoped_pin)
        files=v2.read_assets(scoped_dir/'android',reviewed)
        verified=v2.review(files,reviewed,psl,load('verify-final-apk').PSL,time.time_ns()//1000000)
    overlay=source_overlay(source,candidate_version,scoped_report=reviewed)
    assets=source/ASSETS
    if not (assets/'RUST-NOTICES.txt').is_file(): raise ValueError('verified Rust notices required')
    if not all((source/'app/src/main/jniLibs'/abi/'libpepouz_tcp.so').is_file() for abi in NATIVE):
        raise ValueError('all four verified native libraries required')
    allowed={'domains.txt','RUST-NOTICES.txt','never-blocked.txt','reinforced.txt','experimental-domains.txt','experimental-manifest.txt','experimental-public.der'}
    if {p.name for p in assets.iterdir()}!=allowed: raise ValueError('unexpected source asset inventory')
    if reviewed is None:
        with tempfile.TemporaryDirectory(prefix='pepouz-private-g3-') as tmp:
            files,verified=g3_inputs(psl,Path(tmp),lean,local_bundle)
    if reviewed is not None and THREATS.is_file(): files=dict(files,**{THREATS_ASSET:load('verify-final-apk').threats_anchor()})
    # No automatic publication workflow accompanies the candidate source.
    if (source/'.github').exists(): shutil.rmtree(source/'.github')
    for p in assets.glob('experimental-*'): p.unlink()
    for name,raw in files.items(): (assets/name).write_bytes(raw)
    for path,text in overlay.items(): (source/path).write_text(text,encoding='utf-8')
    result={'schema':'pepouz-private-production-source-v1','package':'fr.pepouz.app',
            'version':candidate_version,'version_code':CANDIDATES[candidate_version],'signed_ads':verified,'signature_mode':'unsigned-only',
            'publication_authorized':False,'operational_approval':False,
            'assets_sha256':{n:hashlib.sha256(raw).hexdigest() for n,raw in files.items()},
            'changed_source_sha256':{str(p):hashlib.sha256((source/p).read_bytes()).hexdigest() for p in overlay}}
    if reviewed is not None: result['scoped_handoff_sha256']=scoped_pin
    (source/'PRIVATE-CANDIDATE.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True);p.add_argument('--psl',type=Path,required=True)
    inputs=p.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--lean',type=Path);inputs.add_argument('--local-bundle',type=Path)
    inputs.add_argument('--allow-network',action='store_true')
    inputs.add_argument('--scoped-dir',type=Path)
    p.add_argument('--scoped-handoff-sha256')
    p.add_argument('--consent-private-candidate',required=True,action='store_true')
    p.add_argument('--candidate-version',choices=tuple(CANDIDATES),default=VERSION)
    a=p.parse_args()
    stage(a.source,a.psl,lean=a.lean,local_bundle=a.local_bundle,allow_network=a.allow_network,candidate_version=a.candidate_version,scoped_dir=a.scoped_dir,scoped_pin=a.scoped_handoff_sha256)
    print('PEPOUZ_PRIVATE_PRODUCTION_SOURCE_PASS (unsigned source only)')
if __name__=='__main__':main()
