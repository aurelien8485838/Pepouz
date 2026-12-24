#!/usr/bin/env python3
"""One name for the application, one for the filter chain. Old names must never come back."""
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
OLD = re.compile('(?i)' + 'bloque' + '[-_ ]?pub' + '|(?<![a-z])p[eé]pouz' + 'e(?![a-df-wyz]p?erimental|xperimental)')
# Signed formats, the address that serves the filters, and a folder on the owner's computer.
# The root key vouches for them and installed applications ask for them: nobody reads them, everybody needs them.
P = 'pepouz' + 'e'
TECHNICAL = (P + '-filters', P + '.advertising-feed', P + '.security-feed', P + '.feed-delegation', P + '.{', P + '."',
             P.upper() + '-CHANGES', P.capitalize() + '-Crypto',
             # Title and description already carried by the private state store, and compared with it.
             'Filter' + ' Lab encrypted state (unpublished)', 'Pepouz Filter' + ' Lab - private encrypted state only')
SIGNED = re.compile(r'^(docs/codex/anchors/|docs/codex/qualification-ads-|filter-lab/production-ads/)')
CHAIN = re.compile(r"(?<!Pépouz’ )(?<!Pépouz' )\bFilter" + r" Lab\b")


class Names(unittest.TestCase):
    def test_no_old_name(self):
        found = []
        names = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split('\0')
        for name in filter(None, names):
            path = ROOT / name
            if SIGNED.match(name) or path.is_symlink() or not path.is_file():
                continue
            if OLD.search(name) and not any(t in name for t in TECHNICAL):
                found.append('fichier ' + name)
            try:
                text = path.read_bytes().decode('utf-8')
            except UnicodeDecodeError:
                continue
            for t in TECHNICAL:
                text = text.replace(t, '')
            for number, line in enumerate(text.split('\n'), 1):
                if OLD.search(line) or CHAIN.search(line):
                    found.append(f'{name}:{number}: {line.strip()[:120]}')
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main()
