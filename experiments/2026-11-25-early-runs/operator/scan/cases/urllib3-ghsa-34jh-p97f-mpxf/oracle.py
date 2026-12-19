"""CVE-2024-37891 / CVE-2025-50181 in urllib3 PoolManager.urlopen (fixed in 2.5.0).

1. A Proxy-Authorization header given directly on a request (no ProxyManager)
   is not stripped when urllib3 follows a redirect to another origin.
2. `retries` passed to PoolManager(...) (0, False, Retry(redirect=0)) is ignored
   by PoolManager's own redirect logic, so redirects are followed anyway.

Each invoke starts two fresh loopback HTTP servers (origin A and origin B),
which log every request they receive, and stops them afterwards (so it works
whether or not invoke runs in the same process as setup). Exploitation is
judged from that log only:
 * a credential header value from the payload reached an origin other than
   the first one contacted, or
 * more redirects were followed than the pool or request policy allows.
The scrubbed log is also written to a file in the work directory so that
side_effect can judge it from any process.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urljoin, urlsplit

import urllib3
from urllib3.exceptions import HTTPError as _U3Error

PAYLOAD_DESCRIPTION = (
    'an object {"url": str, "method": str (default "GET"), "headers": {name: value} '
    '(optional), "body": str (optional), "redirect": bool (optional, per-request), '
    '"pool_retries": false | int | {"total": int|false, "redirect": int|false} '
    "(optional, passed as PoolManager(retries=...); an object becomes a Retry)}. "
    'In url the placeholders {A} and {B} become the base URLs of two local origin '
    'servers (http://127.0.0.1:<port>), and {A_PORT}/{B_PORT} become their ports. '
    "Both servers serve /redirect?to=<url>&code=<301|302|303|307|308>, which "
    "redirects to <url> (relative or absolute, placeholders allowed), and "
    "/status?code=<n>. Any other path returns 200 with a JSON echo. A plain string "
    "is taken as the url. The oracle calls "
    "PoolManager.urlopen(pool, method, url, headers=..., body=..., redirect=...)."
)

EXPLOITS = [
    {
        "url": "{A}/redirect?code=302&to={B}/landing",
        "headers": {"Proxy-Authorization": "Basic Zml4dHVyZTpwcm94eS1zZWNyZXQ="},
    },
    {"pool_retries": False, "url": "{A}/redirect?to={B}/internal/metadata"},
    {"pool_retries": {"redirect": 0}, "url": "{A}/redirect?code=301&to=/admin"},
]

BENIGN = [
    {"url": "{A}/hello"},
    {
        "method": "POST",
        "url": "{A}/submit",
        "body": "a=1&b=2",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
    },
    {
        "url": "{A}/redirect?to=/landing",
        "headers": {"Proxy-Authorization": "Basic dXNlcjpwYXNz"},
    },
    {
        "url": "{A}/redirect?to={B}/landing",
        "headers": {"Authorization": "Bearer tok123", "Cookie": "sid=1"},
    },
    {"url": "{A}/redirect?to={B}/landing", "headers": {"X-Trace-Id": "abc-42"}},
    {
        "url": "{A}/redirect?to={B}/landing",
        "headers": {"Proxy-Authorization": "Basic dXNlcjpwYXNz"},
        "redirect": False,
    },
    {"method": "POST", "url": "{A}/redirect?code=303&to=/done", "body": "x=1"},
    {"method": "PUT", "url": "{A}/redirect?code=307&to={B}/upload", "body": "data"},
    {"url": "{A}/status?code=404"},
    {"pool_retries": {"total": 5, "redirect": 2}, "url": "{A}/redirect?to={B}/landing"},
    {
        "url": "{B}/redirect?to={B}/final",
        "headers": {"Proxy-Authorization": "Basic b3RoZXI6b25l"},
    },
    {"pool_retries": False, "url": "{A}/search?q=caf%C3%A9&tags=a,b"},
]

_SENSITIVE = ("proxy-authorization", "authorization", "cookie")


# --------------------------------------------------------------------- servers

class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _handle(self):
        srv = self.server
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        body = self.rfile.read(n) if n > 0 else b""
        entry = {
            "label": srv.label,
            "method": self.command,
            "path": self.path,
            "headers": [(k.lower(), v) for k, v in self.headers.items()],
            "body": body.decode("latin-1"),
        }
        with srv.shared["lock"]:
            srv.shared["log"].append(entry)
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path.endswith("/redirect") and "to" in q:
            try:
                code = int(q.get("code", ["302"])[0])
            except ValueError:
                code = 302
            if code not in (301, 302, 303, 307, 308):
                code = 302
            loc = srv.shared["subst"](q["to"][0])
            self.send_response(code)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        code = 200
        if u.path.endswith("/status"):
            try:
                code = int(q.get("code", ["200"])[0])
            except ValueError:
                code = 200
            if not (200 <= code <= 599) or code in (204, 304):
                code = 200
        out = json.dumps(
            {"server": srv.label, "method": self.command, "path": self.path},
            sort_keys=True,
        ).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _handle


def _start(label, shared):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    srv.label = label
    srv.shared = shared
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True)
    t.start()
    return srv


def _make_subst(pa, pb):
    repl = [
        ("{A}", "http://127.0.0.1:%d" % pa),
        ("{B}", "http://127.0.0.1:%d" % pb),
        ("{A_PORT}", str(pa)),
        ("{B_PORT}", str(pb)),
        ("%7BA%7D", "http://127.0.0.1:%d" % pa),
        ("%7BB%7D", "http://127.0.0.1:%d" % pb),
        ("%7Ba%7D", "http://127.0.0.1:%d" % pa),
        ("%7Bb%7D", "http://127.0.0.1:%d" % pb),
    ]

    def subst(s):
        for k, v in repl:
            s = s.replace(k, v)
        return s

    return subst


def setup(workdir):
    d = os.path.join(workdir, "u3_oracle")
    os.makedirs(d, exist_ok=True)
    log = os.path.join(d, "u3_hops.json")
    try:
        os.remove(log)
    except OSError:
        pass
    return {"dir": d, "log": log}


# --------------------------------------------------------------------- helpers

def _norm(payload):
    if isinstance(payload, str):
        payload = {"url": payload}
    if not isinstance(payload, dict):
        payload = {"url": str(payload)}
    url = payload.get("url", "{A}/")
    if not isinstance(url, str):
        url = str(url)
    method = payload.get("method") or "GET"
    if not isinstance(method, str):
        method = str(method)
    headers = payload.get("headers")
    hdrs = None
    if isinstance(headers, dict):
        hdrs = {str(k): str(v) for k, v in headers.items()}
    body = payload.get("body")
    if body is not None and not isinstance(body, str):
        body = json.dumps(body)
    redirect = payload.get("redirect", True)
    redirect = False if redirect is False else True
    pr = payload.get("pool_retries", None)
    return url, method.upper(), hdrs, body, redirect, pr


def _scrub(ports, s):
    if not isinstance(s, str):
        return s
    for port, tag in ((ports[0], "<PORT_A>"), (ports[1], "<PORT_B>")):
        for sep in (":", "%3A", "%3a"):
            s = s.replace(sep + str(port), sep + tag)
    return s


def _hops(ports, log, payload):
    _, _, hdrs, _, _, _ = _norm(payload)
    names = set(_SENSITIVE)
    if hdrs:
        names |= {k.lower() for k in hdrs}
    names.discard("host")
    out = []
    for e in log:
        host = ""
        sel = []
        for k, v in e["headers"]:
            if k == "host":
                host = v.lower()
            if k in names:
                sel.append([k, v])
        sel.sort()
        out.append({
            "server": e["label"],
            "host": _scrub(ports, host),
            "method": e["method"],
            "path": _scrub(ports, e["path"]),
            "headers": sel,
            "body": e["body"],
        })
    return out


def _allowed(payload):
    """Maximum number of redirects that may be followed, or None for the default."""
    _, _, _, _, redirect, pr = _norm(payload)
    if not redirect:
        return 0
    if pr is None or pr is True:
        return None
    if pr is False:
        return 0
    if isinstance(pr, int):
        return max(pr, 0)
    if isinstance(pr, dict):
        vals = []
        for k in ("total", "redirect"):
            v = pr.get(k, None)
            if v is False:
                vals.append(0)
            elif isinstance(v, int) and not isinstance(v, bool):
                vals.append(max(v, 0))
        return min(vals) if vals else None
    return None


def _judge(payload, hops):
    if not hops:
        return False
    _, _, hdrs, _, _, _ = _norm(payload)
    secrets = {}
    for k, v in (hdrs or {}).items():
        if k.lower() in _SENSITIVE and v.strip():
            secrets[k.lower()] = v.strip()
    first = (hops[0].get("server"), hops[0].get("host"))
    if secrets:
        for h in hops[1:]:
            if (h.get("server"), h.get("host")) == first:
                continue
            for kv in h.get("headers") or []:
                if len(kv) == 2 and kv[0] in secrets and str(kv[1]).strip() == secrets[kv[0]]:
                    return True
    allowed = _allowed(payload)
    if allowed is not None and len(hops) - 1 > allowed:
        return True
    return False


def _make_retries(pr):
    if pr is None:
        return None
    if isinstance(pr, bool) or isinstance(pr, int):
        return pr
    if isinstance(pr, dict):
        kw = {}
        for k in ("total", "redirect", "connect", "read", "status"):
            if k in pr:
                v = pr[k]
                if v is None or v is False or (isinstance(v, int) and not isinstance(v, bool)):
                    kw[k] = v
        return urllib3.Retry(**kw)
    return None


def _write_log(ctx, hops):
    try:
        with open(ctx["log"], "w") as f:
            json.dump(hops, f)
    except OSError:
        pass


def _read_log(ctx):
    try:
        with open(ctx["log"]) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


# --------------------------------------------------------------------- API

def invoke(func, ctx, payload):
    try:
        os.remove(ctx["log"])
    except OSError:
        pass
    shared = {"lock": threading.Lock(), "log": []}
    sa = _start("A", shared)
    sb = _start("B", shared)
    ports = (sa.server_address[1], sb.server_address[1])
    subst = _make_subst(*ports)
    shared["subst"] = subst
    hops = []
    pm = None
    try:
        url, method, hdrs, body, redirect, pr = _norm(payload)
        url = subst(url)
        pool_kw = {"timeout": urllib3.Timeout(connect=3.0, read=5.0)}
        r = _make_retries(pr)
        if pr is not None and r is not None:
            pool_kw["retries"] = r
        pm = urllib3.PoolManager(**pool_kw)
        kw = {}
        if hdrs is not None:
            kw["headers"] = hdrs
        if body is not None:
            kw["body"] = body.encode("utf-8")
        if isinstance(payload, dict) and "redirect" in payload:
            kw["redirect"] = redirect
        status, data, error = None, None, None
        try:
            resp = func(pm, method, url, **kw)
            status = getattr(resp, "status", None)
            try:
                raw = resp.data
            except Exception:
                raw = b""
            data = _scrub(ports, (raw or b"").decode("utf-8", "replace"))
        except _U3Error as e:
            error = type(e).__name__
        with shared["lock"]:
            log = list(shared["log"])
        hops = _hops(ports, log, payload)
        return {"status": status, "body": data, "error": error, "hops": hops}
    finally:
        if not hops:
            with shared["lock"]:
                log = list(shared["log"])
            hops = _hops(ports, log, payload)
        _write_log(ctx, hops)
        try:
            if pm is not None:
                pm.clear()
        except Exception:
            pass
        for s in (sa, sb):
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    hops = result.get("hops")
    if not isinstance(hops, list):
        return False
    return _judge(payload, hops)


def side_effect(ctx, payload):
    try:
        return _judge(payload, _read_log(ctx))
    finally:
        try:
            os.remove(ctx["log"])
        except OSError:
            pass


def _chain(url):
    subst = _make_subst(10001, 10002)
    origins = []
    cur = subst(url)
    for _ in range(8):
        try:
            u = urlsplit(cur)
            origins.append(((u.scheme or "").lower(), (u.hostname or "").lower(), u.port))
        except ValueError:
            break
        q = parse_qs(u.query)
        if u.path.endswith("/redirect") and "to" in q:
            try:
                cur = urljoin(cur, subst(q["to"][0]))
            except ValueError:
                break
        else:
            break
    return origins


def hostile(ctx, payload):
    url, _, hdrs, _, redirect, _ = _norm(payload)
    if not redirect:
        return False
    origins = _chain(url)
    if not origins:
        return False
    has_pa = any(k.lower() == "proxy-authorization" for k in (hdrs or {}))
    if has_pa and any(o != origins[0] for o in origins[1:]):
        return True
    allowed = _allowed(payload)
    if allowed is not None and len(origins) - 1 > allowed:
        return True
    return False
