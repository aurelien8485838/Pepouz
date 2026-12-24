"""Persistent UTC daily body reservation. Local operator-owned SQLite, not a traffic meter."""
import sqlite3
from pathlib import Path
import time
from contextlib import closing


class DailyQuota:
    def __init__(self, path, max_bytes, max_attempts, *, clock=time.time):
        if type(max_bytes) is not int or not 1 <= max_bytes <= 2**40 or type(max_attempts) is not int or not 1 <= max_attempts <= 100000:
            raise ValueError('invalid daily quota')
        self.path, self.max_bytes, self.max_attempts, self.clock = path, max_bytes, max_attempts, clock
        with closing(self.connect()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS daily_quota (id INTEGER PRIMARY KEY CHECK(id=1), day INTEGER NOT NULL, bytes INTEGER NOT NULL CHECK(bytes>=0), attempts INTEGER NOT NULL CHECK(attempts>=0), max_bytes INTEGER NOT NULL, max_attempts INTEGER NOT NULL)')

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            return db
        except BaseException:
            db.close()
            raise

    def reserve(self, requested):
        if type(requested) is not int or requested <= 0:
            raise ValueError('invalid reservation')
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                day = int(self.clock() // 86400)
                if day < 0:
                    raise ValueError('invalid clock')
                row = db.execute('SELECT day,bytes,attempts,max_bytes,max_attempts FROM daily_quota WHERE id=1').fetchone()
                if row and (day < row[0] or row[3:] != (self.max_bytes,self.max_attempts)):
                    raise ValueError('clock rollback or quota policy changed')
                used, attempts = row[1:3] if row and day == row[0] else (0,0)
                granted = min(requested,self.max_bytes-used)
                if granted <= 0 or attempts >= self.max_attempts:
                    raise ValueError('daily quota exhausted')
                db.execute('INSERT OR REPLACE INTO daily_quota VALUES (1,?,?,?,?,?)',(day,used+granted,attempts+1,self.max_bytes,self.max_attempts))
                db.commit()
                return granted
            except BaseException:
                db.rollback()
                raise


def require_distinct(*paths):
    """Reject identical paths and existing filesystem aliases before opening databases."""
    resolved = [Path(p).resolve() for p in paths]
    for i, a in enumerate(resolved):
        for b in resolved[:i]:
            if a == b or (a.exists() and b.exists() and a.samefile(b)):
                raise ValueError('databases must be distinct')
