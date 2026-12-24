"""Explicitly authorized collection followed by offline candidate preparation.
No signature, admission, publication or implicit proof renewal.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import batch_collect as batch
import cycle
import registry as r
import quality as q
from quota import DailyQuota, require_distinct


def run(cycles, registry, family, at, source_ids, destination, psl, psl_hash,
        budget, producer, config_hash, *, authorized=False, urgent=None, clock=r.now_stamp):
    if authorized is not True or budget.daily_quota is None:
        raise ValueError('explicit network authorization and persistent quota required')
    if family not in cycle.PERIOD or not isinstance(source_ids,(list,tuple)) or not 1 <= len(source_ids) <= 64 or any(type(x) is not str or not x for x in source_ids) or len(set(source_ids)) != len(source_ids):
        raise ValueError('invalid family or source selection')
    ids=tuple(source_ids)
    def prepare(f, started):
        # Reserve cycle before collection; validate every source before any network call.
        for source in ids:
            _, cfg = batch.c.preflight(registry, source, started)
            if cfg['family'] != f:
                raise ValueError('source family mismatch')
        report=batch.run(registry,ids,destination,psl,psl_hash,budget,authorized=True)
        rows=report['results']
        if [x['source_id'] for x in rows] != list(ids) or any(x['state']!='prequalified' or x.get('result',{}).get('observation',{}).get('family')!=f for x in rows):
            raise ValueError('required collection failed or quarantined')
        finished=clock()
        if r.stamp(finished)<r.stamp(started): raise ValueError('clock rollback during collection')
        # Production uses the completion time, not the earlier collection start.
        manifest, bundle=producer(f,finished)
        if manifest.get('as_of') != finished: raise ValueError('production timestamp mismatch')
        return manifest,bundle
    return cycle.run(cycles,family,at,prepare,config_hash,urgent,allow_later_production=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--cycle-db',type=Path,required=True); ap.add_argument('--config',type=Path,required=True); ap.add_argument('--config-sha256',required=True)
    ap.add_argument('--destination',type=Path,required=True); ap.add_argument('--quota-db',type=Path,required=True)
    for key in ('bytes','seconds','attempts','daily-bytes','daily-attempts'): ap.add_argument('--'+key,type=int,required=True)
    ap.add_argument('--authorize-network',action='store_true'); ap.add_argument('--urgent'); ap.add_argument('family',choices=cycle.PERIOD)
    ap.add_argument('sources',nargs='+')
    a=ap.parse_args()
    if not a.authorize_network: ap.error('explicit network authorization required')
    try:
        raw=q.checked(a.config,a.config_sha256,65536)
        cfg=json.loads(raw); root=a.config.resolve().parent
        reg=(root/cfg['registry']).resolve(); spec=cfg['psl']; psl=root/spec['path']; ph=spec['sha256']
        require_distinct(reg,a.cycle_db,a.quota_db)
        producer=cycle.config_producer(a.config,a.config_sha256,a.cycle_db)
        quota=DailyQuota(a.quota_db,a.daily_bytes,a.daily_attempts)
        budget=batch.Budget(a.bytes,a.seconds,a.attempts,daily_quota=quota)
        # Bind selected sources and quota policy to cycle journal as well as pinned production config.
        digest=r.digest(r.canonical(dict(config=a.config_sha256,sources=a.sources,bytes=a.bytes,seconds=a.seconds,attempts=a.attempts,daily_bytes=a.daily_bytes,daily_attempts=a.daily_attempts)).encode())
        with closing(r.connect(reg)) as db, closing(cycle.connect(a.cycle_db)) as cycles:
            result=run(cycles,db,a.family,r.now_stamp(),a.sources,a.destination,psl,ph,budget,producer,digest,authorized=True,urgent=a.urgent)
        print(r.canonical(result)); return cycle.exit_status(result)
    except (ValueError,OSError,TypeError,KeyError,sqlite3.Error,RuntimeError): ap.exit(2,'Collection cycle refused or failed; no publication authorized.\n')

if __name__=='__main__': raise SystemExit(main())
