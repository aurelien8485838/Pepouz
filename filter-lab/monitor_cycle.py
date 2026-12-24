#!/usr/bin/env python3
"""Read-only local maintenance report. No collection, signature or publication."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
import cycle
import registry as r


def inspect(db, at):
    now = int(r.stamp(at).timestamp())
    if now < 86400:
        raise ValueError('invalid monitoring time')
    results = []
    db.execute('BEGIN')
    try:
        for family, period in cycle.PERIOD.items():
            current = now // period * period
            alerts = set()
            slots = {}
            for label, start in [('previous', current-period), ('current', current)]:
                row = db.execute('SELECT state FROM cycles WHERE family=? AND token=?',
                                 (family, 'slot:'+str(start))).fetchone()
                slots[label] = row[0] if row else 'missing'
            if slots['previous'] != 'ready':
                alerts.add('previous_slot_'+slots['previous'])
            if slots['current'] in ('failed','refused','abandoned'):
                alerts.add('current_slot_'+slots['current'])
            last = db.execute('SELECT token,state,started,as_of,artifact_sha256 FROM cycles WHERE family=? ORDER BY started DESC,rowid DESC LIMIT 1', (family,)).fetchone()
            if db.execute("SELECT 1 FROM cycles WHERE family=? AND state='running'", (family,)).fetchone():
                alerts.add('unresolved_cycle')
            if db.execute("SELECT 1 FROM cycles WHERE family=? AND (started>? OR as_of>?)", (family,at,at)).fetchone():
                alerts.add('clock_rollback')
            if last and last[1] != 'ready':
                alerts.add('latest_cycle_'+last[1])
            age = None
            ready = db.execute('SELECT token,digest,bundle FROM latest WHERE family=?', (family,)).fetchone()
            if ready is None:
                alerts.add('no_retained_candidate')
            else:
                recorded = db.execute('SELECT state,started,as_of,artifact_sha256 FROM cycles WHERE family=? AND token=?', (family,ready[0])).fetchone()
                if (not recorded or recorded[0]!='ready' or recorded[3]!=ready[1] or
                        not r.valid_hash(ready[1]) or type(ready[2]) is not bytes or r.digest(ready[2])!=ready[1]):
                    alerts.add('candidate_integrity')
                elif recorded[2] is None:
                    alerts.add('missing_production_time')
                else:
                    produced = int(r.stamp(recorded[2]).timestamp())
                    started = int(r.stamp(recorded[1]).timestamp())
                    if produced < started or produced > now:
                        alerts.add('invalid_production_time')
                    else:
                        age = now-produced
                        if age >= period:
                            alerts.add('candidate_age_at_least_period')
                if last and last[1]=='ready' and last[0]!=ready[0]:
                    alerts.add('candidate_not_latest')
            results.append(dict(family=family, period_seconds=period, slots=slots,
                                candidate_age_seconds=age, alerts=sorted(alerts)))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return dict(as_of=at, families=results, qualification='not_assessed', publication='forbidden')


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--db',type=Path,required=True)
    a=ap.parse_args()
    try:
        with closing(sqlite3.connect(a.db.resolve().as_uri()+'?mode=ro',uri=True,isolation_level=None)) as db:
            report=inspect(db,r.now_stamp())
        print(r.canonical(report))
        return int(any(f['alerts'] for f in report['families']))
    except (ValueError,OSError,TypeError,sqlite3.Error,OverflowError):
        ap.exit(2,'Maintenance journal unavailable or invalid; no qualification established.\n')

if __name__=='__main__': raise SystemExit(main())
