#!/usr/bin/env python3
"""Offline review of the fixed 21f130 H4 probe; never authorizes activation."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median

HEADER = 'profile endpoint test type status ms rcode_low tc answers zero_address_rr nonzero_address_rr cname_rr rcode_full edns_version ede_codes'.split()
ENDPOINTS = {('STANDARD','primary'): 'Cloudflare standard', ('STANDARD','secondary'): 'Google standard', ('PROTECTIVE_CANDIDATE','primary'): 'Cloudflare security', ('PROTECTIVE_CANDIDATE','secondary'): 'DNS4EU security', ('CLEANBROWSING_CANDIDATE','secondary'): 'CleanBrowsing security'}
NAMES = ('example.com','malware.testcategory.com','test.joindns4.eu')
EXPECTED = {(p,e,n,t) for p,e in ENDPOINTS for n in NAMES for t in ('1','28')}

def review(path):
    if path.stat().st_size > 65536:
        raise ValueError('oversized report')
    rows = {}
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.reader(stream, delimiter='\t', strict=True)
        if next(reader, None) != HEADER:
            raise ValueError('invalid header')
        for row in reader:
            if len(row) != len(HEADER):
                raise ValueError('invalid row length')
            key = tuple(row[:4])
            if key not in EXPECTED or key in rows:
                raise ValueError('unexpected or duplicate observation')
            status, ms = row[4:6]
            if not ms.isascii() or not ms.isdecimal() or int(ms) > 120000:
                raise ValueError('invalid duration')
            if status == 'RESPONSE':
                vals = row[6:14]
                if any(not v.isascii() or not (v.isdecimal() or (i==7 and v=='-1')) for i,v in enumerate(vals)):
                    raise ValueError('invalid numeric fields')
                low, tc, answers, zero, nonzero, alias, full, edns = map(int, vals)
                if not (0 <= low <= 15 and tc in (0,1) and 0 <= answers <= 65535 and zero+nonzero+alias <= answers and 0 <= full <= 4095 and full%16 == low and -1 <= edns <= 255):
                    raise ValueError('inconsistent numeric fields')
                codes = row[14].split(',') if row[14] != '-' else []
                if any(not c.isascii() or not c.isdecimal() or int(c)>65535 for c in codes):
                    raise ValueError('invalid EDE')
                data = (full,tc,zero,nonzero)
            elif status.startswith('ERROR_') and status[6:].isascii() and status[6:].isalpha() and row[6:]==['-']*9:
                data = None
            else:
                raise ValueError('invalid status')
            rows[key] = (int(ms), data)
    if rows.keys() != EXPECTED:
        raise ValueError('incomplete report')
    result = {}
    for (p,e), label in ENDPOINTS.items():
        subset = [rows[p,e,n,t] for n in NAMES for t in ('1','28')]
        timings = [ms for ms,data in subset if data is not None]
        def both(name, predicate):
            return all(rows[p,e,name,t][1] is not None and predicate(rows[p,e,name,t][1]) for t in ('1','28'))
        result[label] = {'responses':len(timings),'attempts':6,'median_response_ms':median(timings) if timings else None,
            'legitimate_demo_resolves':both('example.com',lambda d: d[0]==0 and d[1]==0 and d[2]==0 and d[3]>0),
            'cloudflare_demo_zero_address':both('malware.testcategory.com',lambda d: d[0]==0 and d[1]==0 and d[2]>0 and d[3]==0),
            'security_qualified':False}
    return {'scope':'single network, fixed demonstration names; no provider admission or IP transport-family inference','providers':result}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report',type=Path)
    args=parser.parse_args()
    try:
        print(json.dumps(review(args.report),indent=2,ensure_ascii=True))
    except (OSError,ValueError,csv.Error) as exc:
        parser.exit(1,f'Review refused: {exc}\n')

if __name__=='__main__':
    main()
