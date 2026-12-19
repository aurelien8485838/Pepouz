import hashlib
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('verifier',pathlib.Path(__file__).with_name('verify-security-distribution.py'))
v=importlib.util.module_from_spec(spec); spec.loader.exec_module(v)

class DistributionTest(unittest.TestCase):
    def test_pair_and_rejections(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); key=p/'key'; pub=p/'pub'; feed=p/'feed'; manifest=p/'manifest'
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,stderr=subprocess.DEVNULL)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True)
            body=b'example.test\n'; feed.write_bytes(body)
            digest=hashlib.sha256(pub.read_bytes()).hexdigest()
            canonical=b'pepouze.security-feed.v1\nsynthetic\n2\n200\n13\n'+hashlib.sha256(body).hexdigest().encode()+b'\n'
            sig=subprocess.run(['openssl','dgst','-sha256','-sign',str(key)],input=canonical,stdout=subprocess.PIPE,check=True).stdout
            wire=canonical+sig.hex().encode()+b'\n'; manifest.write_bytes(wire)
            def check(source='synthetic',floor=1,now=100,anchor=digest):
                return v.verify(manifest,feed,pub,source,floor,now,anchor)
            self.assertEqual(check(),(2,200,13))
            # Real RSA checks remain active; simulate only stdout line endings
            # from the Windows/Linux openssl rsa -modulus subprocess.
            original_run=subprocess.run
            modulus=original_run(['openssl','rsa','-pubin','-in',str(pub),'-modulus','-noout'],
                                 check=True,stdout=subprocess.PIPE).stdout.rstrip(b'\r\n')
            def with_modulus(output):
                def run(args,*a,**kw):
                    if args[:2]==['openssl','rsa'] and '-modulus' in args:
                        return subprocess.CompletedProcess(args,0,stdout=output)
                    return original_run(args,*a,**kw)
                return mock.patch.object(v.subprocess,'run',side_effect=run)
            for ending in (b'\n',b'\r\n'):
                with self.subTest(eol=ending),with_modulus(modulus+ending):
                    self.assertEqual(check(),(2,200,13))
                    manifest.write_bytes(wire.replace(b'\n200\n',b'\n201\n'))
                    try:
                        with self.assertRaises(subprocess.CalledProcessError): check()
                    finally:
                        manifest.write_bytes(wire)
            for bad_modulus in (modulus,modulus+b'\r',modulus+b'\n\n',
                                modulus+b'\r\nextra\n',b'Modulus=ZZ\n',
                                b'Modulus='+b'F'*256+b'\r\n',
                                b'Modulus='+b'F'*1025+b'\n'):
                with self.subTest(modulus_format=bad_modulus[-16:]),with_modulus(bad_modulus):
                    with self.assertRaisesRegex(ValueError,'unsupported RSA key'): check()
            original=pub.read_bytes()
            lf=original.replace(b'\r\n',b'\n')
            crlf=lf.replace(b'\n',b'\r\n')
            for variant in (lf,crlf):
                pub.write_bytes(variant)
                pin=hashlib.sha256(variant).hexdigest()
                self.assertEqual(check(anchor=pin),(2,200,13))
                if variant != original:
                    with self.assertRaisesRegex(ValueError,'unapproved public key bytes'):
                        check()
            pub.write_bytes(original)
            for args in ({'source':'other'},{'floor':2},{'now':200},{'anchor':'0'*64},{'now':-1}):
                with self.subTest(args=args), self.assertRaises(ValueError): check(**args)
            for bad in (wire[:-1], wire+b'\n', wire.replace(b'\n2\n',b'\n02\n'),wire.replace(b'\n200\n',b'\n201\n'),wire[:-2]+(b'0' if wire[-2:-1]!=b'0' else b'1')+b'\n'):
                manifest.write_bytes(bad)
                with self.subTest(case='envelope'),self.assertRaises((ValueError,subprocess.CalledProcessError)): check()
            manifest.write_bytes(wire)
            for bad in (body[:-1],body+b'x',b'X'+body[1:]):
                feed.write_bytes(bad)
                with self.subTest(case='body'),self.assertRaises(ValueError): check()
            feed.write_bytes(body)
            self.assertEqual(check(),(2,200,13))
            ad_canonical=canonical.replace(b'pepouze.security-feed.v1',b'pepouze.advertising-feed.v1')
            ad_sig=subprocess.run(['openssl','dgst','-sha256','-sign',str(key)],input=ad_canonical,stdout=subprocess.PIPE,check=True).stdout
            ad_wire=ad_canonical+ad_sig.hex().encode()+b'\n'
            manifest.write_bytes(ad_wire)
            self.assertEqual(v.verify(manifest,feed,pub,'synthetic',1,100,digest,'advertising'),(2,200,13))
            with self.assertRaises(ValueError): check()
            manifest.write_bytes(wire)
            with self.assertRaises(ValueError): v.verify(manifest,feed,pub,'synthetic',1,100,digest,'advertising')
            manifest.write_bytes(wire.replace(b'pepouze.security-feed.v1',b'pepouze.advertising-feed.v1'))
            with self.assertRaises(subprocess.CalledProcessError): v.verify(manifest,feed,pub,'synthetic',1,100,digest,'advertising')

if __name__=='__main__': unittest.main()
