#!/usr/bin/env python3
"""One offline scheduler tick; no network, signature, publication or daemon."""
import argparse
import csv
from contextlib import closing
from pathlib import Path
import sqlite3
import cycle
import registry as r


def tick(db, configurations, clock=r.now_stamp):
    """Attempt current slots only. Each family has an independent outcome.

    Reservation and deduplication remain transactional in cycle.run. Never
    reclaim an interrupted worker automatically or replay historical slots.
    """
    if set(configurations) != set(cycle.PERIOD):
        raise ValueError('both family configurations required')
    results = []
    for family in ('security', 'advertising'):
        factory, digest = configurations[family]
        try:
            # Read fresh time after the preceding family, including its work.
            # Validate configuration before reserving any slot.
            producer = factory()
            result = cycle.run(db, family, clock(), producer, digest)
        except (ValueError, OSError, TypeError, KeyError, sqlite3.Error, RuntimeError, csv.Error) as exc:
            # Do not export exception text: it may contain local paths or data.
            result = dict(family=family, state='error', error_type=type(exc).__name__, publication='forbidden')
        results.append(result)
    return dict(results=results, qualification='not_assessed', publication='forbidden')


def exit_status(report):
    return int(any(x['state'] == 'error' or cycle.exit_status(x) for x in report['results']))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--db', type=Path, required=True)
    for family in cycle.PERIOD:
        ap.add_argument('--'+family+'-config', type=Path, required=True)
        ap.add_argument('--'+family+'-sha256', required=True)
    a = ap.parse_args()
    configs = {}
    for family in cycle.PERIOD:
        path = getattr(a, family+'_config')
        digest = getattr(a, family+'_sha256')
        configs[family] = (lambda path=path, digest=digest: cycle.config_producer(path, digest, a.db), digest)
    try:
        with closing(cycle.connect(a.db)) as db:
            report = tick(db, configs)
        print(r.canonical(report))
        return exit_status(report)
    except (ValueError, OSError, sqlite3.Error):
        ap.exit(2, 'Scheduler tick refused; no publication authorized.\n')


if __name__ == '__main__':
    raise SystemExit(main())
