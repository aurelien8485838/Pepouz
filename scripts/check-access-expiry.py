#!/usr/bin/env python3
"""Weekly read-only warning before a production access token expires.

An expired token would stop renewals, and every phone would then lose its filter
silently. Only GET requests to fixed addresses. Prints a label and a number of
days, never a token, an identifier or an answer.
"""
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

WARN_DAYS = 35
DAY = 86400
GITHUB = "https://api.github.com/repos/aurelien8485838/Pepouz-Filter-Lab-State"
CLOUDFLARE = "https://api.cloudflare.com/client/v4/user/tokens/verify"
ACCESSES = {"PEPOUZ_ADS_STATE_TOKEN": GITHUB, "PEPOUZ_STATE_TOKEN": GITHUB, "CLOUDFLARE_API_TOKEN": CLOUDFLARE}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kw):
        return None


def get(url, token):
    """Status, expiry header and bounded body. The token is sent to the fixed address only."""
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "User-Agent": "Pepouz-Access/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=30) as answer:
            return answer.status, answer.headers.get("github-authentication-token-expiration"), answer.read(262145)
    except urllib.error.HTTPError as refused:
        refused.close()
        return refused.code, None, b""


def moment(text):
    """Seconds since 1970 from '2027-01-23 18:59:04 UTC', '… +0100' or '2027-01-23T18:59:04Z'."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d+)? ?(UTC|Z|[+-]\d\d:?\d\d)", text)
    if not match:
        raise ValueError("unreadable expiry")
    zone = "+0000" if match[3] in ("UTC", "Z") else match[3].replace(":", "")
    return datetime.datetime.strptime(match[1] + match[2] + zone, "%Y-%m-%d%H:%M:%S%z").timestamp()


def verdict(url, token, now, fetch=get):
    """(state, days left). A token without an end date is valid; a doubt is never reported as valid."""
    status, expiry, body = fetch(url, token)
    if url == CLOUDFLARE:
        # Only a user token can describe itself here. The renewal job proves the access itself every few hours.
        if status != 200:
            return "UNREADABLE", None
        answer = json.loads(body)
        result = answer.get("result") if type(answer) is dict and answer.get("success") is True else None
        if type(result) is not dict or result.get("status") != "active":
            return "REFUSED", None
        expiry = result.get("expires_on")
    elif status != 200:
        return "REFUSED", None
    if expiry is None:
        return "NO_END_DATE", None
    days = int((moment(expiry) - now) // DAY)
    return ("RENEW_NOW" if days < WARN_DAYS else "VALID"), days


def main(env=os.environ, now=None, fetch=get, pause=time.sleep):
    now = time.time() if now is None else now
    present = [name for name in ACCESSES if env.get(name)]
    if not present:
        print("::error::No access to check")
        return 2
    failed = False
    for name in present:
        for last in (False, True):
            try:
                state, days = verdict(ACCESSES[name], env[name], now, fetch)
                break
            except (OSError, ValueError, AttributeError, TypeError):
                state, days = "UNCONFIRMED", None
                if not last:
                    pause(20)
        line = name + ": " + state + ("" if days is None else f", {days} days left")
        bad = state not in ("VALID", "NO_END_DATE", "UNREADABLE")
        failed |= bad
        print(("::error::" if bad else "::warning::" if state == "UNREADABLE" else "") + line)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
