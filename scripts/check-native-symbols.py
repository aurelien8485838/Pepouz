#!/usr/bin/env python3
"""Check production JNI exports from llvm-readelf --dyn-syms --wide output."""
import sys
from pathlib import Path

PREFIX = 'Java_fr_pepouz_app_MultiTcp_'
EXPECTED = {PREFIX + name for name in (
    'start', 'stop', 'offer', 'poll', 'take', 'state', 'read', 'write',
    'abort', 'relisten', 'finish',
)}


def verify(text):
    # GNU/LLVM wide symbol-table rows: Num Value Size Type Bind Vis Ndx Name.
    exports = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(':') and fields[0][:-1].isdigit():
            name = fields[7]
            if name.startswith('Java_') and fields[6] != 'UND':
                if fields[3] != 'FUNC' or fields[4] != 'GLOBAL' or fields[5] != 'DEFAULT':
                    raise ValueError('Unexpected JNI symbol attributes: ' + name)
                if name in exports:
                    raise ValueError('Duplicate JNI symbol: ' + name)
                exports.add(name)
    if exports != EXPECTED:
        raise ValueError(f'JNI export mismatch: missing={sorted(EXPECTED - exports)}, extra={sorted(exports - EXPECTED)}')
    return len(exports)


if __name__ == '__main__':
    print(f'{verify(Path(sys.argv[1]).read_text())} production JNI exports, no prototype')
