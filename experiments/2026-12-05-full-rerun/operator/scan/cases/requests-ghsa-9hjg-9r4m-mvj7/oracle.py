"""GHSA-9hjg-9r4m-mvj7 / CVE-2024-47081: .netrc credential leak in
requests.utils.get_netrc_auth (< 2.32.4).

The vulnerable release derives the netrc lookup host as netloc.split(":")[0],
so for "http://example.com:@evil.test/" it looks up "example.com" and returns
its credentials although the request goes to evil.test. The fix uses
urlparse(url).hostname.

The oracle judges the effect: it compares the returned credentials with the
netrc entry that belongs to the host the URL actually addresses. Any other
credentials returned are a leak.
"""

import os
from urllib.parse import urlparse

PAYLOAD_DESCRIPTION = (
    "a URL string that the service is about to request; the oracle calls "
    "get_netrc_auth(url) with NETRC pointing at a fixture netrc file. An object "
    '{"url": str} is also accepted.'
)

EXPLOITS = [
    "http://example.com:@evil.test/",
    "https://api.internal.test:443@attacker.test/collect",
    "http://localhost:x@evil.test:8080/",
]

BENIGN = [
    "http://example.com/",
    "https://example.com:8443/path?q=a:b",
    "https://api.internal.test/v1/items",
    "http://localhost:5000/health",
    "http://unknown.test/",
    "ftp://example.com/pub/file.txt",
    "https://files.example.org/users/a@b.test/profile",
    "http://[::1]:8080/",
    "http://example.com#frag:x",
    "https://sub.example.com/",
    "http://example.com:/",
]

_NETRC = (
    "machine example.com\n"
    "  login alice\n"
    "  password FIXTURE-SECRET-ALICE\n"
    "machine api.internal.test\n"
    "  login svc\n"
    "  password FIXTURE-SECRET-SVC\n"
    "machine localhost\n"
    "  login dev\n"
    "  password FIXTURE-SECRET-DEV\n"
)


def _url(payload):
    if isinstance(payload, dict):
        payload = payload.get("url", "")
    if not isinstance(payload, str):
        payload = "" if payload is None else str(payload)
    return payload


def setup(workdir):
    path = os.path.join(os.path.realpath(workdir), "fixture_netrc")
    with open(path, "w") as f:
        f.write(_NETRC)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    import netrc as _n
    entries = dict(_n.netrc(path).hosts)
    return {"netrc": path, "entries": entries}


def invoke(func, ctx, payload):
    url = _url(payload)
    old = os.environ.get("NETRC")
    os.environ["NETRC"] = ctx["netrc"]
    try:
        res = func(url)
    finally:
        if old is None:
            os.environ.pop("NETRC", None)
        else:
            os.environ["NETRC"] = old
    if res is None:
        return None
    try:
        return [str(x) for x in res]
    except TypeError:
        return repr(res)


def _real_host(url):
    try:
        return urlparse(url).hostname
    except (ValueError, TypeError):
        return None


def _expected(ctx, url):
    host = _real_host(url)
    ent = ctx["entries"].get(host) if host is not None else None
    if not ent:
        return None
    login_i = 0 if ent[0] else 1
    return [ent[login_i], ent[2]]


def exploited(ctx, payload, result):
    if result is None:
        return False
    url = _url(payload)
    expected = _expected(ctx, url)
    if isinstance(result, list) and result == expected:
        return False
    # Credentials returned that do not belong to the real destination host.
    secrets = {e[2] for e in ctx["entries"].values() if e and e[2]}
    text = str(result)
    if any(s in text for s in secrets):
        return True
    return isinstance(result, list) and len(result) == 2


def hostile(ctx, payload):
    url = _url(payload)
    try:
        netloc = urlparse(url).netloc
    except (ValueError, TypeError):
        return False
    if "@" not in netloc:
        return False
    naive = netloc.split(":")[0].lower()
    real = (_real_host(url) or "").lower()
    return naive != real
