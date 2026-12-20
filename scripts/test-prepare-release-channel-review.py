#!/usr/bin/env python3
import copy, importlib.util, json, pathlib, unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('release',ROOT/'prepare-release-channel-review.py')
r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
def sig():
    return dict(schema='pepouz-final-apk-binary-review-v1',apk_sha256=r.APK,apk_bytes=r.APK_BYTES,
        source_unsigned_sha256=r.UNSIGNED,signer_sha256=r.CERT,package='fr.bloquepub.app',version=r.VERSION,version_code=r.CODE,
        binary_checks='passed',payload_unchanged=True,private_candidate=True,operational_approval=False,publication_authorized=False,
        runtime_qualification=False,signed_ads=dict(sequence=3,bytes=151444,domains=6538,expires_ms=r.EXPIRES,
            body_sha256='89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c',
            der_sha256='416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10'))
def signed_bytes(x):return json.dumps(x).encode()
class Tests(unittest.TestCase):
    def test_exact_metadata(self):
        x=r.check_metadata(r.expected_metadata())
        self.assertEqual(x['asset_sha256'],r.APK);self.assertEqual(x['asset_bytes'],2391411)
        self.assertEqual(x['install_path'],f'/update/v0.9.2/{r.APK}/2391411/BloquePub.apk')
    def test_sidecar_optional_but_not_substitute(self):
        x=r.expected_metadata();x['assets'].append({'name':'BloquePub.apk.sha256'})
        r.check_metadata(x)
        x['assets'][0]['digest']=None
        with self.assertRaises(ValueError):r.check_metadata(x)
    def test_metadata_refusals(self):
        for modify in (lambda x:x.update(draft=True),lambda x:x.update(prerelease=True),
                       lambda x:x.update(tag_name='v0.9.3'),lambda x:x.update(draft=0),
                       lambda x:x['assets'][0].update(state='new'),lambda x:x['assets'][0].update(size=True),
                       lambda x:x['assets'][0].update(size=2391412),lambda x:x['assets'][0].update(digest='sha256:'+'1'*64),
                       lambda x:x['assets'][0].update(browser_download_url='https://evil.invalid/BloquePub.apk'),
                       lambda x:x['assets'][0].update(name='Pepouz.apk'),lambda x:x['assets'].append({'name':'other.apk'}),
                       lambda x:x['assets'].append(copy.deepcopy(x['assets'][0]))):
            x=r.expected_metadata();modify(x)
            with self.subTest(x=x),self.assertRaises(ValueError):r.check_metadata(x)
    def test_anti_rollback(self):
        for kwargs in ({'current':'0.9.2'},{'current':'0.9.3'},{'current_code':39},{'code':True},{'version':'00.9.2'},{'version':'9999999999.1.1'}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):r.check_metadata(r.expected_metadata(),**kwargs)
    def test_report_and_expiry(self):
        raw=signed_bytes(sig());self.assertEqual(r.signing(raw,r.EXPIRES-1,r.sha(raw))['version'],r.VERSION)
        for t in (0,r.EXPIRES,r.EXPIRES+1):
            with self.subTest(t=t),self.assertRaises(ValueError):r.signing(raw,t,r.sha(raw))
        with self.assertRaises(ValueError):r.signing(raw,r.EXPIRES-1)
    def test_report_refusals_even_if_pin_matches(self):
        for k,v in [('publication_authorized',True),('operational_approval',True),('payload_unchanged',False),('version_code',True),
                    ('signer_sha256','0'*64),('apk_sha256','0'*64),('source_unsigned_sha256','0'*64),('private_candidate',False)]:
            x=sig();x[k]=v;raw=signed_bytes(x)
            with self.subTest(k=k),self.assertRaises(ValueError):r.signing(raw,r.EXPIRES-1,r.sha(raw))
    def test_duplicates_and_nonfinite(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'[]'):
            with self.assertRaises(ValueError):r.parse(raw)
    def test_binary_pin_refused_before_tools(self):
        with patch.object(r,'load_verifier') as verify:
            with self.assertRaises(ValueError):r.check_binary(b'not apk',pathlib.Path('.'))
            verify.assert_not_called()
    def test_release_lock(self):
        text=(ROOT.parent/'.github/workflows/android.yml').read_text()
        r.check_release_lock(text)
        for bad in (text.replace('if: ${{ false }}','if: ${{ true }}'),
                    text.replace('      contents: read\n    steps:\n      - name: Refuse CI signing','      contents: write\n    steps:\n      - name: Refuse CI signing'),
                    text.replace('          exit 1\n','          echo skipped\n'),
                    text+'          gh release create v0.9.2\n',text+'          echo "${{ secrets.BP_KEY_B64 }}"\n'):
            with self.assertRaises(ValueError):r.check_release_lock(bad)
if __name__=='__main__':unittest.main(verbosity=2)
