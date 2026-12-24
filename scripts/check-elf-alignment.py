#!/usr/bin/env python3
"""Check PT_LOAD alignments in llvm-readelf -lW output, fail closed."""
import sys
from pathlib import Path


def verify(text):
    loads = [fields for line in text.splitlines()
             if (fields := line.split()) and fields[0] == 'LOAD']
    if not loads:
        raise ValueError('No ELF LOAD segments found')
    for fields in loads:
        if len(fields) < 8:
            raise ValueError(f'Malformed LOAD row: {fields}')
        alignment = int(fields[-1], 0)
        offset, virtual, physical, file_size, mem_size = (
            int(value, 16) for value in fields[1:6])
        if (min(offset, virtual, physical, file_size, mem_size) < 0
                or file_size > mem_size
                or alignment < 16384 or alignment & (alignment - 1)
                or offset % alignment != virtual % alignment):
            raise ValueError(f'Invalid LOAD alignment or size: {fields}')
    return len(loads)


if __name__ == '__main__':
    print(f'{verify(Path(sys.argv[1]).read_text())} aligned ELF LOAD segments')
