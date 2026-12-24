#!/usr/bin/env python3
"""Validate complete benchmark records; output only deterministic aggregates."""
import math
import re
import sys
from pathlib import Path

SIZES = (32, 128, 512, 1472)
RECORD = re.compile(r"size=([0-9]+) median_ns=([0-9]+\.[0-9]+) checksum=([0-9]+)")


def validate(text):
    lines = text.splitlines()
    if len(lines) != len(SIZES):
        raise ValueError("unexpected record count")
    result = []
    for size, line in zip(SIZES, lines):
        match = RECORD.fullmatch(line)
        if not match or int(match[1]) != size:
            raise ValueError("invalid size or record")
        elapsed = float(match[2])
        checksum = int(match[3])
        if not math.isfinite(elapsed) or elapsed <= 0 or not 0 <= checksum <= 200000 * 65535:
            raise ValueError("invalid time or checksum")
        result.append(f"{size} {checksum}")
    return "\n".join(result)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("expected one report path")
        print(validate(Path(sys.argv[1]).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        sys.exit(f"Invalid benchmark: {exc}")
