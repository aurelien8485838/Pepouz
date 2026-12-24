#!/usr/bin/env python3
"""Candidate-blind popularity screen. Not a benign corpus or an admission gate."""
import hashlib
import http.client
import time
from urllib.parse import urljoin, urlsplit
import importlib.util
import re
from pathlib import Path

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

q = load("qualify-security-feed")
s = load("security-feed-suffixes")
ID_URL = "https://tranco-list.eu/top-1m-id"
TOP = 100_000
MAX_RAW = 4 * 1024 * 1024
ID = re.compile(rb"[A-Z0-9]{3,16}")

class RankingFetchError(ValueError):
    """Fixed diagnostic codes only; never include response contents."""


def download(url, limit, *, connect=None):
    """Strict bounded HTTPS for Tranco, including unambiguous chunked bodies."""
    from collect import PinnedHTTPS
    if connect is None:
        connect = PinnedHTTPS
    if type(limit) is not int or not 1 <= limit <= MAX_RAW:
        raise RankingFetchError("BOUNDS")
    allowed = re.compile(r"/(?:top-1m-id|download/[A-Z0-9]{3,16}/100000)/?")
    deadline = time.monotonic() + 60
    visited = set()
    requested_path = urlsplit(url).path.rstrip("/")
    for _ in range(3):
        part = urlsplit(url)
        if (part.scheme != "https" or part.netloc != "tranco-list.eu"
                or part.query or part.fragment or not allowed.fullmatch(part.path)
                or part.path.rstrip("/") != requested_path
                or url in visited):
            raise RankingFetchError("REDIRECT_OR_ENDPOINT_REFUSED")
        visited.add(url)
        conn = connect(part.hostname, deadline)
        try:
            conn.request("GET", part.path, headers={"Accept-Encoding": "identity",
                         "User-Agent": "Pepouz-Filter-Lab/1.0", "Connection": "close"})
            conn.transport.settimeout(conn.remaining())
            with conn.getresponse() as response:
                if response.status in (301, 302, 303, 307, 308):
                    locations = response.headers.get_all("Location", [])
                    if len(locations) != 1:
                        raise RankingFetchError("REDIRECT_REFUSED")
                    url = urljoin(url, locations[0])
                    continue
                if response.status != 200:
                    raise RankingFetchError("HTTP_STATUS_REFUSED")
                lengths = response.headers.get_all("Content-Length", [])
                encodings = response.headers.get_all("Content-Encoding", [])
                transfer = response.headers.get_all("Transfer-Encoding", [])
                if encodings not in ([], ["identity"]):
                    raise RankingFetchError("CONTENT_ENCODING_REFUSED")
                if transfer == ["chunked"] and not lengths and response.chunked:
                    length = None
                elif not transfer and len(lengths) == 1 and re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                    length = int(lengths[0])
                    if not 0 < length <= limit:
                        raise RankingFetchError("BODY_BOUNDS")
                else:
                    raise RankingFetchError("BODY_FRAMING_REFUSED")
                result = bytearray()
                while length is None or len(result) < length:
                    conn.transport.settimeout(conn.remaining())
                    size = min(65536, limit + 1 - len(result))
                    if length is not None:
                        size = min(size, length - len(result))
                    chunk = response.read1(size)
                    if not chunk:
                        break
                    result.extend(chunk)
                    if len(result) > limit:
                        raise RankingFetchError("BODY_BOUNDS")
                conn.remaining()
                if not result or (length is not None and len(result) != length):
                    raise RankingFetchError("BODY_TRUNCATED")
                return bytes(result)
        finally:
            conn.close()
    raise RankingFetchError("REDIRECT_REFUSED")


def acquire(fetch):
    """Use a stable list identifier, never requests to the ranked domains."""
    raw_id = fetch(ID_URL, 128)
    identifier = raw_id.strip()
    if not ID.fullmatch(identifier):
        raise ValueError("invalid ranking ID")
    list_id = identifier.decode("ascii")
    url = f"https://tranco-list.eu/download/{list_id}/{TOP}"
    raw = fetch(url, MAX_RAW)
    return list_id, raw

def parse(raw, count):
    if type(count) is not int or not 1 <= count <= TOP or not 0 < len(raw) <= MAX_RAW:
        raise ValueError("ranking bounds refused")
    ranks = {}
    invalid = 0
    lines = raw.splitlines()
    if len(lines) != count:
        raise ValueError("incomplete ranking")
    for pos, line in enumerate(lines, 1):
        # No headers, embedded quotes, host paths or ambiguous separators.
        rank, sep, name = line.partition(b",")
        if not sep or rank != str(pos).encode("ascii") or b"," in name:
            raise ValueError("nonconsecutive ranking")
        if not name or len(name) > 253:
            raise ValueError("invalid ranking row")
        try:
            canonical = q.normalized_domain(name)
        except ValueError:
            invalid += 1
            continue
        if canonical in ranks:
            raise ValueError("duplicate ranking domain")
        ranks[canonical] = pos
    if not ranks:
        raise ValueError("no valid ranked domains")
    return ranks, invalid

def screen(base, additions, psl, pin, identifier, raw, *, count=TOP):
    if not isinstance(identifier, str) or not ID.fullmatch(identifier.encode("ascii")):
        raise ValueError("invalid ranking identity")
    ranks, invalid = parse(raw, count)
    namespace = s.load(psl, pin, conservative=False)
    groups = {}
    for domain, rank in ranks.items():
        name = s.registrable(domain.decode("ascii"), namespace)
        if name is not None:
            groups[name] = min(rank, groups.get(name, rank))
    def cohort(domains):
        direct = {d for d in domains if d in ranks}
        related = set()
        unknown = 0
        for d in domains:
            name = s.registrable(d.decode("ascii"), namespace)
            if name is None:
                unknown += 1
            elif d not in direct and name in groups:
                related.add(d)
        return {
            "rules": len(domains),
            "ranked_exact_matches": len(direct),
            "ranked_exact_top_1000": sum(ranks[d] <= 1000 for d in direct),
            "ranked_exact_top_10000": sum(ranks[d] <= 10000 for d in direct),
            "related_registrable_domain_only": len(related),
            "registrable_unknown": unknown,
            "exact_match_review_required": bool(direct),
        }
    if base & additions:
        raise ValueError("screen cohorts overlap")
    return {
        "schema": "pepouz-popular-domain-screen-v1",
        "status": "SCREENED",
        "provider": "Tranco",
        "list_id": identifier,
        "list_url": f"https://tranco-list.eu/download/{identifier}/{count}",
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "rows": count,
        "canonical_names": len(ranks),
        "invalid_domain_rows": invalid,
        "unique_registrable_groups": len(groups),
        "baseline": cohort(base),
        "additions": cohort(additions),
        "candidate_blind_source": True,
        "benign_labels_attested": False,
        "false_positive_rate_established": False,
        "operational_approval": False,
        "redistribution_authorized": False,
    }
