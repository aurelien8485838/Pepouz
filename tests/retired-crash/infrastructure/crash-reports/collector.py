"""Candidate loopback-only collector; TLS is required at the qualified reverse proxy."""
import argparse
import http.server
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

TTL = 29 * 86400  # one day margin for independent purge, not a physical erasure guarantee
MAX_ROWS = 100_000
SCHEMA = re.compile(rb'\{"schema":1,"versionCode":([1-9][0-9]{0,9}),"java":(0|[1-9][0-9]{0,2}),"native":(0|[1-9][0-9]{0,2})\}')


def parse(body):
    m = SCHEMA.fullmatch(body) if len(body) <= 80 else None
    if not m:
        return None
    v, j, n = map(int, m.groups())
    return (v, j, n) if v <= 2147483647 and j <= 255 and n <= 255 and j+n else None


class Store:
    def __init__(self, path):
        self.path = Path(path)
        if self.path.is_symlink() or self.path.parent.is_symlink():
            raise ValueError('Private database path required')
        if self.path.parent.stat().st_mode & 0o077:
            raise ValueError('Private directory required')
        with closing(self.connect()) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS reports (received INTEGER NOT NULL, version INTEGER NOT NULL, java INTEGER NOT NULL, native INTEGER NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS report_age ON reports(received)')
            db.execute('CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY CHECK(id=1), last INTEGER NOT NULL)')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=2)
        try:
            # Persistent rollback journal is needed for recovery after process death.
            mode = db.execute('PRAGMA journal_mode=DELETE').fetchone()[0]
            if mode.lower() != 'delete':
                raise sqlite3.OperationalError('Rollback journal unavailable')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA secure_delete=ON')
            db.execute('PRAGMA temp_store=MEMORY')
            return db
        except BaseException:
            db.close()
            raise

    @staticmethod
    def prune(db, now):
        previous = db.execute('SELECT last FROM clock WHERE id=1').fetchone()
        if now <= 0 or (previous and now < previous[0]):
            # Uncertain clock: discard rather than extend retention.
            db.execute('DELETE FROM reports')
        else:
            db.execute('DELETE FROM reports WHERE received <= ? OR received > ?', (now-TTL, now))
        db.execute('INSERT OR REPLACE INTO clock VALUES(1,?)', (now,))

    def purge(self, now):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self.prune(db, now)

    def accept(self, body, now):
        report = parse(body)
        if report is None or now <= 0:
            return 400
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self.prune(db, now)
            if db.execute('SELECT count(*) FROM reports').fetchone()[0] >= MAX_ROWS:
                return 503
            db.execute('INSERT INTO reports VALUES(?,?,?,?)', (now, *report))
        return 204


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def log_message(self, *_):
        pass  # no address, request line or user-agent logs

    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def reply(self, status):
        self.close_connection = True
        self.send_response_only(status)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()

    def do_POST(self):
        if self.path != '/v1/crash':
            return self.reply(404)
        lengths = self.headers.get_all('Content-Length') or []
        types = self.headers.get_all('Content-Type') or []
        if self.headers.get_all('Transfer-Encoding') or len(lengths) != 1 or not re.fullmatch(r'[1-9][0-9]?', lengths[0]):
            return self.reply(400)
        size = int(lengths[0])
        if size > 80:
            return self.reply(413)
        if types != ['application/json'] or self.headers.get_all('Content-Encoding'):
            return self.reply(415)
        try:
            body = self.rfile.read(size)
            status = self.server.store.accept(body, int(time.time())) if len(body) == size else 400
        except (OSError, sqlite3.Error):
            status = 503
        self.reply(status)

    def do_GET(self):
        self.reply(405)


class Server(http.server.HTTPServer):
    def handle_error(self, request, client_address):
        pass  # never dump incoming request metadata


def main():
    p = argparse.ArgumentParser()
    p.add_argument('mode', choices=['serve', 'purge'])
    p.add_argument('--db', required=True)
    p.add_argument('--port', type=int, default=8765)
    args = p.parse_args()
    os.umask(0o077)
    store = Store(args.db)
    if args.mode == 'purge':
        store.purge(int(time.time()))
    else:
        store.purge(int(time.time()))
        with Server(('127.0.0.1', args.port), Handler) as server:
            server.store = store
            server.serve_forever()


if __name__ == '__main__':
    main()
