#!/usr/bin/env python3
"""Bounded, explicitly authorized candidate collection. No admission or publication."""
import argparse
from contextlib import closing
import http.client
from pathlib import Path
import ssl
import subprocess
import sys
import time
import collect as c
import registry as r
from quota import DailyQuota, require_distinct

# Worker receives only a validated URL and fixed resource limits. No DB access.
# Exit 3 is a transient transport failure; all other failures are terminal.
def worker(url, limit, seconds):
    try:
        data = c.download(url, limit, seconds)
    except (ssl.SSLError, ValueError, http.client.HTTPException):
        return 2
    except OSError:
        return 3
    sys.stdout.buffer.write(data)
    return 0


class TransientError(OSError):
    pass


def isolated_download(url, limit, seconds):
    c.endpoint(url)
    if type(limit) is not int or not 1 <= limit <= c.MAX_BYTES or type(seconds) is not int or not 1 <= seconds <= 60:
        raise ValueError('invalid bounds')
    # subprocess.run kills and waits for the child on TimeoutExpired, including DNS/header stalls.
    try:
        proc = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--worker', url, str(limit), str(seconds)],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=seconds, check=False)
    except subprocess.TimeoutExpired as exc:
        raise TransientError('worker deadline') from exc
    if proc.returncode == 3:
        raise TransientError('transient transport error')
    if proc.returncode != 0 or not 0 < len(proc.stdout) <= limit:
        raise ValueError('worker refused acquisition')
    return proc.stdout


class Budget:
    def __init__(self, total_bytes, total_seconds, attempts, per_attempt_seconds=30, *, clock=time.monotonic, sleeper=time.sleep, transport=isolated_download, daily_quota=None):
        for value, maximum in [(total_bytes,64*c.MAX_BYTES),(total_seconds,3600),(attempts,64),(per_attempt_seconds,60)]:
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('invalid batch budget')
        self.remaining_bytes=total_bytes; self.remaining_attempts=attempts
        self.clock=clock; self.sleeper=sleeper; self.transport=transport
        self.deadline=clock()+total_seconds; self.per_attempt_seconds=per_attempt_seconds
        self.reserved_bytes=0; self.attempted=0; self.daily_quota=daily_quota

    def download(self, url):
        # Reserve full maximum response size even on failure. No refund; failures may have transferred bytes.
        for retry in range(2):
            seconds=min(self.per_attempt_seconds,int(self.deadline-self.clock()))
            limit=min(c.MAX_BYTES,self.remaining_bytes)
            if seconds < 1 or limit < 1 or self.remaining_attempts < 1:
                raise ValueError('batch budget exhausted')
            if self.daily_quota is not None:
                limit=self.daily_quota.reserve(limit)
            self.remaining_bytes-=limit; self.reserved_bytes+=limit
            self.remaining_attempts-=1; self.attempted+=1
            # SQLite may have waited on a competing writer. Charge the reservation,
            # but never start a worker with a deadline calculated before that wait.
            if self.daily_quota is not None:
                seconds=min(seconds,int(self.deadline-self.clock()))
                if seconds < 1:
                    raise ValueError('batch deadline exhausted after quota reservation')
            try:
                data=self.transport(url,limit,seconds)
                if self.clock() >= self.deadline or type(data) is not bytes or not 0 < len(data) <= limit:
                    raise ValueError('batch response outside bounds')
                return data
            except TransientError:
                if retry or self.deadline-self.clock() < 2 or not self.remaining_attempts or not self.remaining_bytes:
                    raise
                self.sleeper(1)
        raise AssertionError('unreachable')


def run(db, source_ids, destination, psl, psl_hash, budget, *, authorized=False):
    if authorized is not True:
        raise ValueError('explicit network authorization required')
    if not isinstance(source_ids,(list,tuple)) or not 1 <= len(source_ids) <= 64 or any(type(x) is not str or not x for x in source_ids) or len(set(source_ids)) != len(source_ids):
        raise ValueError('explicit unique source IDs required')
    results=[]
    for source_id in source_ids:
        if budget.clock() >= budget.deadline or not budget.remaining_attempts or not budget.remaining_bytes:
            results.append({'source_id':source_id,'state':'not_attempted_budget'})
            continue
        try:
            result=c.collect(db,source_id,destination,psl,psl_hash,authorized=True,downloader=budget.download)
            results.append({'source_id':source_id,'state':result['observation']['state'],'result':result})
        except (ValueError,OSError,http.client.HTTPException):
            results.append({'source_id':source_id,'state':'refused_or_failed'})
    return {'results':results,'attempts':budget.attempted,'reserved_body_bytes':budget.reserved_bytes,'publication':'forbidden'}


def main():
    if len(sys.argv)==5 and sys.argv[1]=='--worker':
        return worker(sys.argv[2],int(sys.argv[3]),int(sys.argv[4]))
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',type=Path,required=True); p.add_argument('--destination',type=Path,required=True)
    p.add_argument('--psl',type=Path,required=True); p.add_argument('--psl-sha256',required=True)
    p.add_argument('--bytes',type=int,required=True); p.add_argument('--seconds',type=int,required=True); p.add_argument('--attempts',type=int,required=True)
    p.add_argument('--quota-db',type=Path,required=True); p.add_argument('--daily-bytes',type=int,required=True); p.add_argument('--daily-attempts',type=int,required=True)
    p.add_argument('--authorize-network',action='store_true'); p.add_argument('sources',nargs='+')
    a=p.parse_args()
    if not a.authorize_network: p.error('explicit network authorization required')
    try:
        require_distinct(a.db, a.quota_db)
        budget=Budget(a.bytes,a.seconds,a.attempts,daily_quota=DailyQuota(a.quota_db,a.daily_bytes,a.daily_attempts))
        with closing(r.connect(a.db)) as db:
            result=run(db,a.sources,a.destination,a.psl,a.psl_sha256,budget,authorized=True)
        print(r.canonical(result)); return int(any(x['state']!='prequalified' for x in result['results']))
    except (ValueError,OSError,r.sqlite3.Error): p.exit(2,'Batch refused; no publication authorized.\n')

if __name__=='__main__': raise SystemExit(main())
