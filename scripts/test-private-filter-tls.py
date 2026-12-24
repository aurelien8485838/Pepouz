#!/usr/bin/env python3
"""Private loopback TLS integration: ephemeral credentials and synthetic .test names only."""
import hashlib
import http.client
import http.server
import importlib.util
import pathlib
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

spec = importlib.util.spec_from_file_location('probe', pathlib.Path(__file__).with_name('probe-security-host.py'))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

def sha(data): return hashlib.sha256(data).hexdigest()

def openssl(*args, **kwargs):
    return subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=20, **kwargs).stdout

class PrivateTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.p = pathlib.Path(cls.tmp.name)
        cert, key = cls.p/'tls.pem', cls.p/'tls.key'
        openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert))
        cls.context = ssl.create_default_context(cafile=str(cert))
        cls.routes = {}
        for family in ('security','advertising'):
            private, public = cls.p/(family+'.key'), cls.p/(family+'.pem')
            openssl('genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(private))
            openssl('pkey','-in',str(private),'-pubout','-out',str(public))
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                status, headers, body = cls.routes.get(self.path,(404,{},b''))
                self.send_response(status)
                for name,value in headers.items(): self.send_header(name,value)
                self.send_header('Content-Length',str(len(body)))
                self.end_headers(); self.wfile.write(body)
        cls.server = http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain(cert,key)
        cls.server.socket = tls.wrap_socket(cls.server.socket,server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever,daemon=True); cls.thread.start()
        cls.addClassCleanup(cls.close_server)
    @classmethod
    def close_server(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(5)
    def setUp(self):
        self.routes.clear()
        for family in ('security','advertising'): self.publish(family,2)
    def publish(self,family,seq):
        body=f'{family}-{seq}.example.test\n'.encode()
        expiry=time.time_ns()//1000000+3600000
        canonical=f'pepouze.{family}-feed.v1\nsynthetic\n{seq}\n{expiry}\n{len(body)}\n{sha(body)}\n'.encode()
        signature=openssl('dgst','-sha256','-sign',str(self.p/(family+'.key')),input=canonical)
        for suffix,data in [('manifest',canonical+signature.hex().encode()+b'\n'),('body',body)]:
            self.routes[f'/{family}/{suffix}']=(200,{'Cache-Control':'no-store'},data)
    def fetch(self,url,limit,context=None,host='localhost'):
        # Only the test adapter remaps the fixed port to an ephemeral loopback port.
        return probe.fetch(url,limit,lambda *_args,**_kwargs:http.client.HTTPSConnection(host,self.server.server_port,timeout=3,context=context or self.context))
    def qualify(self,family,floor=1):
        pub=self.p/(family+'.pem')
        return probe.qualify(f'https://localhost/{family}/manifest',f'https://localhost/{family}/body',pub,'synthetic',floor,sha(pub.read_bytes()),self.fetch,family=family)
    def test_both_families_renew_and_reject_rollback(self):
        for family in ('security','advertising'):
            self.assertEqual(self.qualify(family)[0],2)
            self.publish(family,3)
            self.assertEqual(self.qualify(family,2)[0],3)
            self.publish(family,2)
            with self.assertRaises(ValueError): self.qualify(family,3)
    def test_inconsistent_pair(self):
        self.routes['/security/body']=(200,{'Cache-Control':'no-store'},b'wrong.example.test\n')
        with self.assertRaisesRegex(ValueError,'feed mismatch'): self.qualify('security')
        self.assertEqual(self.qualify('advertising')[0],2)
    def test_stale_cache(self):
        _,headers,body=self.routes['/security/body']; self.routes['/security/body']=(200,{**headers,'Age':'1'},body)
        with self.assertRaisesRegex(ValueError,'age'): self.qualify('security')
    def test_redirect(self):
        self.routes['/security/body']=(302,{'Location':'https://example.test/'},b'')
        with self.assertRaisesRegex(ValueError,'status'): self.qualify('security')
    def test_untrusted_certificate(self):
        with self.assertRaises(ssl.SSLCertVerificationError): self.fetch('https://localhost/security/body',4096,ssl.create_default_context())
    def test_hostname_mismatch(self):
        with self.assertRaises(ssl.SSLCertVerificationError): self.fetch('https://localhost/security/body',4096,host='127.0.0.1')

if __name__=='__main__': unittest.main(verbosity=2)
