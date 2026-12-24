"""Offline conservative suffix gate for signing; PSL text or JDK ZIP, reviewed digest required."""
import hashlib
import io
import re
import zipfile
from pathlib import Path

MAX_PSL = 4 * 1024 * 1024
ROOTS = frozenset('google.com google.fr googleapis.com storage.googleapis.com microsoft.com microsoftonline.com live.com outlook.com apple.com icloud.com amazon.com amazon.fr amazonaws.com cloudfront.net github.com github.io githubusercontent.com pages.dev workers.dev vercel.app netlify.app weebly.com myshopify.com wordpress.com blogspot.com azurewebsites.net web.app firebaseapp.com onrender.com herokuapp.com edgeone.dev ionoscloud.com cprapid.com service-public.fr impots.gouv.fr ameli.fr franceconnect.gouv.fr caf.fr laposte.fr orange.fr free.fr sfr.fr bouyguestelecom.fr paypal.com paypal.fr'.split())
# A blocked ancestor of any protected root must also be refused.
PROTECTED = frozenset('.'.join(r.split('.')[i:]) for r in ROOTS for i in range(len(r.split('.'))))


def text_rules(raw):
    """Require both official sections in order; never accept a partial text file."""
    markers = ('// ===BEGIN ICANN DOMAINS===', '// ===END ICANN DOMAINS===',
               '// ===BEGIN PRIVATE DOMAINS===', '// ===END PRIVATE DOMAINS===')
    stage = 0
    for line in raw.decode('utf-8').splitlines():
        line = line.strip()
        if line in markers:
            if stage >= 4 or line != markers[stage]:
                raise ValueError('invalid suffix section order')
            stage += 1
        elif line and not line.startswith('//'):
            if stage not in (1, 3):
                raise ValueError('rule outside suffix section')
            yield (stage == 3), line
    if stage != 4:
        raise ValueError('incomplete suffix reference')


def load(path, reviewed_sha256, *, conservative=True):
    if not isinstance(reviewed_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', reviewed_sha256):
        raise ValueError('invalid reviewed suffix digest')
    with Path(path).open('rb') as f:
        raw = f.read(MAX_PSL + 1)
    if len(raw) > MAX_PSL or hashlib.sha256(raw).hexdigest() != reviewed_sha256:
        raise ValueError('suffix reference differs from reviewed bytes')
    exact, wild, exceptions, sections = set(), set(), set(), set()
    try:
        if raw.startswith(b'PK'):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                entries = z.infolist()
                if not entries or len(entries) > 10000 or sum(i.file_size for i in entries) > MAX_PSL or len({i.filename for i in entries}) != len(entries):
                    raise ValueError('invalid suffix archive')
                records = []
                for i in entries:
                    for line in z.read(i).split(b'\n'):
                        if not line:
                            continue
                        if line[0] not in (0, 1):
                            raise ValueError('invalid suffix section')
                        records.append((line[0], line[1:].decode('utf-8')))
        else:
            records = text_rules(raw)
        for section, rule in records:
            sections.add(section)
            rule = rule.lower()
            target = exact
            if rule.startswith('*.'):
                target, rule = wild, rule[2:]
            elif rule.startswith('!'):
                target, rule = exceptions, rule[1:]
            rule = rule.encode('idna').decode('ascii')
            if not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)*', rule):
                raise ValueError('invalid suffix rule')
            target.add(rule)
    except (zipfile.BadZipFile, UnicodeError, RuntimeError, NotImplementedError) as e:
        raise ValueError('invalid suffix reference') from e
    if sections != {0, 1} or not exact or not wild:
        raise ValueError('incomplete suffix reference')
    rules = exact, wild, exceptions
    return conservative_rules(rules) if conservative else rules


def conservative_rules(rules):
    exact, wild, exceptions = rules
    ancestors = {".".join(rule.split(".")[i:]) for rule in exact | wild for i in range(1, len(rule.split(".")))}
    return exact | ancestors | wild, wild, exceptions


def registrable(domain, rules):
    """PSL registrable domain, without the separate protected-root policy."""
    exact, wild, exceptions = rules
    parts = domain.split(".")
    length = 1  # prevailing default rule *
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in exceptions:
            length = len(parts) - i - 1
            break
        if suffix in exact or (i+1 < len(parts) and ".".join(parts[i+1:]) in wild):
            length = max(length, len(parts)-i)
    return None if len(parts) <= length else ".".join(parts[-(length+1):])


def blocked(domain, rules):
    exact, wild, exceptions = rules
    if domain in PROTECTED:
        return True
    # An exception overrides wildcard matching at that exact name. Explicit
    # conflicting rules are refused conservatively rather than trusted.
    if domain in exact:
        return True
    return domain not in exceptions and '.' in domain and domain.split('.', 1)[1] in wild
