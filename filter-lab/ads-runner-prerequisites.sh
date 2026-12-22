#!/usr/bin/env bash
# Production runner tools, from the signed Ubuntu archive only. Fails closed.
set -euo pipefail
if ! command -v b3sum >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq --no-install-recommends b3sum
fi
# Official BLAKE3 test vector for the empty input.
test "$(printf '' | b3sum --no-names)" = af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
openssl version
python3 -c 'import sqlite3; assert hasattr(sqlite3.Connection, "serialize")'
