import email.message
import socket
import unittest
from unittest.mock import patch, MagicMock
import test_registry as fixtures
import collect as c

class TransportTest(unittest.TestCase):
    def test_endpoints(self):
        self.assertEqual(c.endpoint('https://example.org/a').hostname,'example.org')
        for url in ['http://example.org/a','https://user@example.org/a','https://example.org:444/a','https://example.org/a?q=x','https://example.org/a#x','https://example.org./a','https://example.org/a b','https://example.org']:
            with self.subTest(url=url), self.assertRaises(ValueError): c.endpoint(url)
    def test_private_dns(self):
        for ip in ['127.0.0.1','10.0.0.1','169.254.169.254','224.0.0.1','100.64.0.1','192.0.2.1']:
            with patch.object(c.socket,'getaddrinfo',return_value=[(socket.AF_INET,1,6,'',(ip,443))]), self.assertRaises(ValueError): c.addresses('example.org')
    def test_public_dns(self):
        ans=[(socket.AF_INET,1,6,'',('8.8.8.8',443))]
        with patch.object(c.socket,'getaddrinfo',return_value=ans): self.assertEqual(c.addresses('example.org'),ans)
    def response(self,status=200,headers=None,chunks=(b'abc',)):
        m=MagicMock(); m.status=status; m.headers=email.message.Message()
        for k,v in (headers if headers is not None else [('Content-Length','3')]): m.headers[k]=v
        m.read1.side_effect=chunks; m.__enter__.return_value=m
        return m
    def run_download(self,response,**kw):
        with patch.object(c,'PinnedHTTPS') as factory:
            conn=factory.return_value; conn.getresponse.return_value=response; conn.remaining.return_value=1
            try: return c.download('https://example.org/a',**kw)
            finally: conn.close.assert_called_once()
    def test_success(self): self.assertEqual(self.run_download(self.response(chunks=(b'a',b'bc'))),b'abc')
    def test_redirect(self):
        with self.assertRaises(ValueError): self.run_download(self.response(status=302))
    def test_status(self):
        with self.assertRaises(ValueError): self.run_download(self.response(status=503))
    def test_framing(self):
        for h in [[], [('Content-Length','3'),('Content-Length','3')],[('Content-Length','3'),('Transfer-Encoding','chunked')],[('Content-Length','3'),('Content-Encoding','gzip')],[('Content-Length','-1')]]:
            with self.subTest(h=h), self.assertRaises(ValueError): self.run_download(self.response(headers=h))
    def test_size(self):
        with self.assertRaises(ValueError): self.run_download(self.response(),max_bytes=2)
    def test_cert_history_limit_only_fixed_endpoint(self):
        with patch.object(c,'PinnedHTTPS') as factory:
            conn=factory.return_value
            conn.getresponse.return_value=self.response(chunks=(b'abc',))
            conn.remaining.return_value=1
            self.assertEqual(c.download(c.CERT_HISTORY_URL,max_bytes=c.CERT_HISTORY_LIMIT),b'abc')
            with self.assertRaises(ValueError):
                c.download('https://example.org/a',max_bytes=c.CERT_HISTORY_LIMIT)
            with self.assertRaises(ValueError):
                c.download(c.CERT_HISTORY_URL,max_bytes=c.CERT_HISTORY_LIMIT+1)

    def test_truncation(self):
        with self.assertRaises(ValueError): self.run_download(self.response(chunks=(b'a',b'')))
    def test_deadline(self):
        conn=c.PinnedHTTPS('example.org',0)
        with self.assertRaises(TimeoutError): conn.remaining()

class CollectTest(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RegistryTest(); self.f.setUp(); self.addCleanup(self.f.doCleanups); self.f.register()
    def invoke(self,authorized=True):
        f=self.f
        with patch.object(c.r,'now_stamp',return_value=fixtures.NOW):
            return c.collect(f.db,f.config['source_id'],f.root,f.psl,f.ph,authorized=authorized)
    def test_consent(self):
        with patch.object(c,'download') as d, self.assertRaises(ValueError): self.invoke(False)
        d.assert_not_called()
    def test_success(self):
        with patch.object(c,'download',return_value=b'ads.test\n'):
            result=self.invoke()
        self.assertEqual(result['observation']['state'],'prequalified'); self.assertEqual(result['publication'],'forbidden')
    def test_variation(self):
        with patch.object(c,'download',side_effect=[b'ads.test\n',b'other.test\n']):
            self.invoke(); result=self.invoke()
        self.assertEqual(result['observation']['state'],'quarantine')
    def test_failure_no_observation(self):
        with patch.object(c,'download',side_effect=TimeoutError), self.assertRaises(TimeoutError): self.invoke()
        self.assertEqual(c.r.export(self.f.db)['observations'],[])
    def test_disabled(self):
        c.r.disable(self.f.db,self.f.config['source_id'],fixtures.NOW)
        with patch.object(c,'download') as d, self.assertRaises(ValueError): self.invoke()
        d.assert_not_called()
    def test_config_race(self):
        def change(url):
            self.f.db.execute('UPDATE sources SET config_hash=?',('a'*64,)); return b'ads.test\n'
        with patch.object(c,'download',side_effect=change), self.assertRaisesRegex(ValueError,'changed during acquisition'): self.invoke()
        self.assertEqual(c.r.export(self.f.db)['observations'],[])

class HostsCollectTest(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RegistryTest(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.f.config.update(semantics='deny-exact', source_format='hosts')
        self.f.register()
    def invoke(self, body):
        f=self.f
        with patch.object(c.r,'now_stamp',return_value=fixtures.NOW):
            return c.collect(f.db,f.config['source_id'],f.root,f.psl,f.ph,authorized=True,downloader=lambda _:body)
    def test_exact_and_provenance(self):
        from pathlib import Path
        body=b'# attribution\n127.0.0.1 ads.test\n0.0.0.0 sub.ads.test\n'
        result=self.invoke(body)
        self.assertEqual(result['observation']['state'],'prequalified')
        self.assertEqual(Path(result['raw_source']).read_bytes(),body)
        self.assertEqual(Path(result['candidate']).read_bytes(),b'pepouz:ads:scope:v1\ne:ads.test\ne:sub.ads.test\n')
        self.assertEqual(result['observation']['conversion']['source_sha256'],c.r.digest(body))
        self.assertEqual(result['observation']['conversion']['candidate_sha256'],result['sha256'])
    def test_refused_conversion(self):
        with self.assertRaises(ValueError): self.invoke(b'0.0.0.0 ads.test\n192.0.2.1 other.test\n')
        self.assertEqual(c.r.export(self.f.db)['observations'],[])
        self.assertEqual(len(list(self.f.root.glob('collection-*/source.hosts'))),1)
    def test_original_required(self):
        self.f.c.write_bytes(b'pepouz:ads:scope:v1\ne:ads.test\n')
        self.assertEqual(self.f.observe()['state'],'quarantine')
    def test_wrong_semantics(self):
        self.f.config['semantics']='deny-suffix'
        with self.assertRaises(ValueError): c.r.validate(self.f.config)
    def test_original_digest_mismatch(self):
        f=self.f; raw=f.root/'original'; raw.write_bytes(b'0.0.0.0 ads.test\n')
        f.c.write_bytes(b'pepouz:ads:scope:v1\ne:ads.test\n')
        result=c.r.observe(f.db,f.config['source_id'],f.c,c.r.digest(f.c.read_bytes()),f.psl,f.ph,fixtures.COLLECTED,fixtures.NOW,raw_source=raw,raw_sha256='a'*64)
        self.assertEqual(result['state'],'quarantine')

class CollectCliQuotaTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.args=['collect.py','--db',str(self.root/'registry.db'),'source','--destination',str(self.root),'--psl',str(self.root/'psl'),'--psl-sha256','a'*64,'--authorize-network']
        self.quota=['--quota-db',str(self.root/'quota.db'),'--daily-bytes','100','--daily-attempts','1']
    def invoke(self, extra):
        with patch('sys.argv',self.args+extra): return c.main()
    def test_quota_required(self):
        with patch.object(c.r,'connect') as db, self.assertRaises(SystemExit) as exc: self.invoke([])
        self.assertEqual(exc.exception.code,2); db.assert_not_called()
    def test_shared_quota_consumed(self):
        from quota import DailyQuota
        def fake_collect(*args,**kwargs):
            kwargs['downloader']('https://example.org/a')
            return {'observation':{'state':'prequalified'}}
        with patch.object(c,'collect',side_effect=fake_collect), patch('batch_collect.subprocess.run') as net:
            net.return_value.returncode=0; net.return_value.stdout=b'a'
            self.assertEqual(self.invoke(self.quota),0)
            with self.assertRaises(SystemExit) as exc: self.invoke(self.quota)
            self.assertEqual(exc.exception.code,2); net.assert_called_once()
        with self.assertRaises(ValueError): DailyQuota(self.root/'quota.db',100,1).reserve(1)
    def test_alias_refused(self):
        from quota import require_distinct
        import os
        a=self.root/'registry.db'; a.touch(); b=self.root/'alias.db'; os.link(a,b)
        with self.assertRaises(ValueError): require_distinct(a,b)
        with self.assertRaises(ValueError): require_distinct(a,a)
        with patch.object(c.r,'connect') as db, self.assertRaises(SystemExit): self.invoke(['--quota-db',str(b),'--daily-bytes','100','--daily-attempts','1'])
        db.assert_not_called()
