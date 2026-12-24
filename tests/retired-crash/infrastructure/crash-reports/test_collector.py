import http.client
import subprocess
import sys
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import collector as c

GOOD = b'{"schema":1,"versionCode":35,"java":2,"native":1}'

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = c.Store(Path(self.tmp.name)/'reports.db')
        self.now = 2*c.TTL

    def rows(self):
        with sqlite3.connect(self.store.path) as db:
            return db.execute('SELECT * FROM reports').fetchall()

    def test_schema(self):
        self.assertEqual(c.parse(GOOD), (35,2,1))
        for bad in [b'', GOOD+b' ', GOOD.replace(b'35',b'0'), GOOD.replace(b'35',b'2147483648'), GOOD.replace(b'2,',b'256,'), GOOD.replace(b'2,',b'0,').replace(b'1}',b'0}'), GOOD.replace(b'2,',b'02,'), GOOD.replace(b'2,',b'"2",'), GOOD[:-1]+b',"ip":"x"}', GOOD.replace(b'java',b'Java'), GOOD.replace(b'2,',b'-1,'), b'x'*81]:
            with self.subTest(bad=bad):
                self.assertIsNone(c.parse(bad))
                self.assertEqual(self.store.accept(bad,self.now),400)
        self.assertEqual(self.rows(),[])

    def test_retention(self):
        self.assertEqual(self.store.accept(GOOD,self.now),204)
        self.store.accept(GOOD,self.now+1)
        self.store.purge(self.now+c.TTL)
        self.assertEqual(self.rows(),[(self.now+1,35,2,1)])
        self.store.purge(self.now+c.TTL+1)
        self.assertEqual(self.rows(),[])

    def test_clock_rollback(self):
        self.store.accept(GOOD,self.now)
        c.Store(self.store.path).purge(self.now-1)
        self.assertEqual(self.rows(),[])

    def test_capacity(self):
        with patch.object(c,'MAX_ROWS',1):
            self.assertEqual(self.store.accept(GOOD,self.now),204)
            self.assertEqual(self.store.accept(GOOD,self.now),503)
            self.assertEqual(self.store.accept(GOOD,self.now+c.TTL),204)
            self.assertEqual(len(self.rows()),1)

    def test_http(self):
        with c.Server(('127.0.0.1',0),c.Handler) as s:
            s.store=self.store
            t=threading.Thread(target=s.serve_forever,daemon=True); t.start()
            try:
                def request(method,path,body=None,headers=None):
                    conn=http.client.HTTPConnection('127.0.0.1',s.server_port,timeout=4)
                    try:
                        conn.request(method,path,body,headers or {})
                        r=conn.getresponse(); self.assertEqual(r.read(),b''); return r.status
                    finally: conn.close()
                h={'Content-Type':'application/json'}
                self.assertEqual(request('POST','/v1/crash',GOOD,h),204)
                self.assertEqual(request('POST','/v1/crash?x=1',GOOD,h),404)
                self.assertEqual(request('GET','/v1/crash'),405)
                self.assertEqual(request('POST','/v1/crash',GOOD,{}),415)
                self.assertEqual(request('POST','/v1/crash',b'x'*81,h),413)
                self.assertEqual(request('POST','/v1/crash',b'bad',h),400)
                self.assertEqual(len(self.rows()),1)
            finally: s.shutdown(); t.join()

    def test_interrupted_transaction(self):
        self.assertEqual(self.store.accept(GOOD,self.now),204)
        # Force modified pages to disk, then terminate without rollback/close.
        code = """import os, sqlite3, sys
from collector import Store
s=Store(sys.argv[1]); db=s.connect()
db.execute('PRAGMA cache_size=1')
db.execute('BEGIN IMMEDIATE')
db.execute('DELETE FROM reports')
db.executemany('INSERT INTO reports VALUES(?,?,?,?)', [(123,35,2,1)]*5000)
os._exit(73)
"""
        result=subprocess.run([sys.executable,'-c',code,str(self.store.path)],
                              cwd=Path(__file__).resolve().parent,timeout=10)
        self.assertEqual(result.returncode,73)
        self.assertEqual(self.rows(),[(self.now,35,2,1)])
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(),('ok',))
        self.assertEqual(c.Store(self.store.path).accept(GOOD,self.now+1),204)
        self.assertEqual(len(self.rows()),2)

    def test_private_directory(self):
        Path(self.tmp.name).chmod(0o755)
        with self.assertRaises(ValueError): c.Store(Path(self.tmp.name)/'other.db')
        Path(self.tmp.name).chmod(0o700)

if __name__=='__main__': unittest.main()
