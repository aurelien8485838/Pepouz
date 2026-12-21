"""Bounded CERT Polska v2 TSV chronology, review-only. No domain export."""
import datetime as dt
import io
import re
import registry as r

URL='https://hole.cert.pl/domains/v2/domains.csv'
MAX_BYTES=32*1024*1024
MAX_ROWS=500000
HEADERS={b'PozycjaRejestru\tAdresDomeny\tDataWpisu\tDataWykreslenia',
         b'RegisterPositionId\tDomainAddress\tInsertDate\tDeleteDate'}
TIME=re.compile(rb'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:\+00:00|Z)\Z')


def timestamp(raw):
    if not TIME.fullmatch(raw):
        raise ValueError('explicit UTC chronology required')
    return dt.datetime.fromisoformat(raw.decode('ascii').replace('Z','+00:00'))


def compare(raw,active_names,at):
    """Report only aggregate reconciliation; insertion is not revalidation time."""
    now=r.stamp(at)
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES or type(active_names) is not set:
        raise ValueError('history bounds')
    ids=set(); active=set(); removed=set()
    rows=recent_additions=recent_withdrawals=recent_active=0
    oldest=newest=None
    for i,line in enumerate(io.BytesIO(raw)):
        line=line.removesuffix(b'\n').removesuffix(b'\r')
        if i==0 and line in HEADERS:
            continue
        if not 0<len(line)<=512 or rows>=MAX_ROWS:
            raise ValueError('history row bounds')
        fields=line.split(b'\t')
        if len(fields)!=4 or not re.fullmatch(rb'[1-9][0-9]{0,18}',fields[0]):
            raise ValueError('history fields')
        identifier=int(fields[0])
        if identifier in ids:raise ValueError('duplicate register position')
        ids.add(identifier)
        name=r.stage.review.qualify.normalized_domain(fields[1])
        inserted=timestamp(fields[2])
        deleted=timestamp(fields[3]) if fields[3] else None
        if inserted>now or (deleted is not None and not inserted<=deleted<=now):
            raise ValueError('invalid history chronology')
        rows+=1
        recent_additions+=int(now-inserted<dt.timedelta(hours=24))
        if deleted is None:
            if name in active:raise ValueError('duplicate active domain')
            active.add(name)
            recent_active+=int(now-inserted<dt.timedelta(hours=24))
        else:
            removed.add(name)
            recent_withdrawals+=int(now-deleted<dt.timedelta(hours=24))
        last=inserted if deleted is None else deleted
        oldest=inserted if oldest is None else min(oldest,inserted)
        newest=last if newest is None else max(newest,last)
    if not rows or not active:
        raise ValueError('missing current history')
    # A re-listed domain may occur in both sets. Historical deletions never
    # override a current active record, and a mismatch never grants eligibility.
    withdrawn=removed-active
    return {'schema':'pepouz-cert-history-screen-v1',
            'status':'RECONCILED' if active==active_names else 'DIFFERENT_SNAPSHOT',
            'observed_utc':now.isoformat(),
            'rows':rows,'active_domains':len(active),'withdrawn_only_domains':len(withdrawn),
            'relisted_domains':len(active&removed),
            'active_only_in_history':len(active-active_names),
            'active_only_in_text':len(active_names-active),
            'withdrawn_only_still_in_text':len(withdrawn&active_names),
            'insertions_last_24h':recent_additions,'withdrawals_last_24h':recent_withdrawals,
            'active_inserted_last_24h':recent_active,
            'oldest_insertion_utc':oldest.isoformat(),'latest_event_utc':newest.isoformat(),
            'history_sha256':r.digest(raw),'label_freshness_attested':False,
            'independence_attested':False,'admissible':False,'publication_authorized':False}
