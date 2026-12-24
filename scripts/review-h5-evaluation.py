#!/usr/bin/env python3
"""Review aggregate H5 output for a preselected signal mask; no admission."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'filter-lab'))
from quality import metric, LIMITS, MAX_ROWS


def review(raw, mask):
    if type(mask) is not int or not 1 <= mask <= 31 or len(raw) > 8192:
        raise ValueError('invalid mask or report size')
    rows = list(csv.reader(io.StringIO(raw.decode('ascii'), newline=''), delimiter='\t', strict=True))
    if len(rows) != 34 or rows[0] != ['mask', 'benign', 'malicious']:
        raise ValueError('invalid aggregate format')
    counts = []
    for i, row in enumerate(rows[1:]):
        if len(row) != 3 or row[0] != (str(i) if i < 32 else 'total'):
            raise ValueError('invalid aggregate row')
        if any(not x.isdecimal() or len(x) > 6 for x in row[1:]):
            raise ValueError('invalid count')
        counts.append(tuple(map(int, row[1:])))
    benign, malicious = counts.pop()
    if not benign or not malicious or benign + malicious > MAX_ROWS or tuple(map(sum, zip(*counts))) != (benign, malicious):
        raise ValueError('inconsistent aggregate totals')
    fp = sum(b for i, (b, m) in enumerate(counts) if i & mask == mask)
    tp = sum(m for i, (b, m) in enumerate(counts) if i & mask == mask)
    p, f, r = LIMITS['security']
    metrics = {'precision': metric(tp, tp+fp, p), 'fpr': metric(fp, benign, f, True), 'recall': metric(tp, malicious, r)}
    return {'report_sha256': hashlib.sha256(raw).hexdigest(), 'required_mask': mask,
            'counts': {'tp': tp, 'fp': fp, 'tn': benign-fp, 'fn': malicious-tp},
            'metrics': metrics, 'numerical_thresholds_met': all(x['passed'] for x in metrics.values()),
            'qualified': False, 'limitations': 'Aggregate only; provenance, representativeness, freshness, preselection and independence not established. No activation.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('report', type=Path)
    p.add_argument('--required-mask', type=int, required=True)
    a = p.parse_args()
    try:
        with a.report.open('rb') as f:
            raw = f.read(8193)
        print(json.dumps(review(raw, a.required_mask), indent=2))
    except (OSError, ValueError, csv.Error):
        p.exit(1, 'Aggregate rejected: check format, counts and mask.\n')

if __name__ == '__main__':
    main()
