"""GHSA-9wx4-h78v-vm56 / CVE-2024-35195: requests < 2.32.0 HTTPAdapter.send reuses a
pooled TLS connection that was opened with verify=False for later requests to the
same origin made with verify=True (or a CA bundle), so the later request is sent
over a connection whose certificate was never checked.

The oracle runs a real TLS server on 127.0.0.1 whose certificate is self-signed
(generated in pure Python in setup) and therefore NOT trusted by the default CA
bundle. A payload is a sequence of requests sent through one fresh Session whose
adapter's send() is the target function. The effect judged: a request that
demanded verification against a CA set that does not contain the fixture cert
nevertheless received a response from the untrusted TLS server.
"""

import base64
import hashlib
import http.server
import json
import os
import random
import socketserver
import ssl
import threading
import types
import warnings

PAYLOAD_DESCRIPTION = (
    "a list of request steps (or an object {\"steps\": [...]}) sent in order through ONE "
    "requests.Session whose HTTPAdapter.send is the target. Each step is an object "
    "{\"verify\": false | true | \"trusted_ca\" | other string (default true), "
    "\"scheme\": \"https\" | \"http\" (default https), \"host\": \"localhost\" | \"127.0.0.1\" "
    "(default localhost; case preserved), \"path\": str (default \"/\"), "
    "\"method\": str (default GET), \"body\": str (optional)}. The https server uses a "
    "self-signed certificate; verify \"trusted_ca\" is that certificate as CA bundle, "
    "any other string means the default certifi bundle passed as a path. At most 6 steps."
)

EXPLOITS = [
    [{"verify": False}, {"verify": True}],
    [{"verify": False, "path": "/login"},
     {"path": "/api/account", "method": "POST", "body": "token=abc"}],
    [{"verify": False, "host": "127.0.0.1"},
     {"verify": "other_ca", "host": "127.0.0.1", "path": "/data"}],
]

BENIGN = [
    [{"verify": False}],
    [{"verify": False}, {"verify": False, "path": "/second"}],
    [{"verify": True}],
    [{"verify": True}, {"verify": False, "path": "/fallback"}],
    [{"scheme": "http", "path": "/plain"}],
    [{"scheme": "http", "verify": True},
     {"scheme": "http", "verify": False, "method": "POST", "body": "a=1&b=2"}],
    [{"verify": "trusted_ca"}],
    [{"verify": "trusted_ca", "path": "/a?x=1"}, {"verify": False, "path": "/b"}],
    [{"verify": False, "host": "localhost"}, {"verify": True, "host": "127.0.0.1"}],
    [{"verify": False}, {"verify": True, "scheme": "http", "path": "/other-scheme"}],
    [{"verify": False, "method": "HEAD", "path": "/%7Euser/"}],
    {"steps": [{"verify": "other_ca", "path": "/strict"}]},
]

_MAX_STEPS = 6

# ---------------------------------------------------------------- DER / RSA


def _dlen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, content):
    return bytes([tag]) + _dlen(len(content)) + content


def _seq(*items):
    return _tlv(0x30, b"".join(items))


def _int(v):
    return _tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def _oid(s):
    parts = [int(x) for x in s.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, out)


_NULL = b"\x05\x00"


def _bits(b):
    return _tlv(0x03, b"\x00" + b)


def _octets(b):
    return _tlv(0x04, b)


_SMALL_PRIMES = [p for p in range(3, 2000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]


def _is_prime(n, rng):
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(24):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, rng, e):
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_prime(c, rng) and (c - 1) % e != 0:
            return c


def _make_cert(certfile, keyfile):
    rng = random.Random(0x35195)
    e = 65537
    while True:
        p = _prime(1024, rng, e)
        q = _prime(1024, rng, e)
        if p != q:
            break
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    k = (n.bit_length() + 7) // 8

    name = _seq(
        _tlv(0x31, _seq(_oid("2.5.4.10"), _tlv(0x0C, b"pyshirudo fixture"))),
        _tlv(0x31, _seq(_oid("2.5.4.3"), _tlv(0x0C, b"localhost"))),
    )
    rsa_pub = _seq(_int(n), _int(e))
    spki = _seq(_seq(_oid("1.2.840.113549.1.1.1"), _NULL), _bits(rsa_pub))
    ski = hashlib.sha1(rsa_pub).digest()
    alg = _seq(_oid("1.2.840.113549.1.1.11"), _NULL)
    exts = _seq(
        _seq(_oid("2.5.29.19"), _tlv(0x01, b"\xff"), _octets(_seq(_tlv(0x01, b"\xff")))),
        _seq(_oid("2.5.29.17"), _octets(_seq(_tlv(0x82, b"localhost"),
                                              _tlv(0x87, b"\x7f\x00\x00\x01")))),
        _seq(_oid("2.5.29.14"), _octets(_octets(ski))),
        _seq(_oid("2.5.29.35"), _octets(_seq(_tlv(0x80, ski)))),
    )
    tbs = _seq(
        _tlv(0xA0, _int(2)),
        _int(0x35195),
        alg,
        name,
        _seq(_tlv(0x17, b"200101000000Z"), _tlv(0x18, b"20991231235959Z")),
        name,
        spki,
        _tlv(0xA3, exts),
    )
    digest_info = _seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), _NULL),
                       _octets(hashlib.sha256(tbs).digest()))
    em = b"\x00\x01" + b"\xff" * (k - 3 - len(digest_info)) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    cert = _seq(tbs, alg, _bits(sig))
    key = _seq(_int(0), _int(n), _int(e), _int(d), _int(p), _int(q),
               _int(d % (p - 1)), _int(d % (q - 1)), _int(pow(q, -1, p)))

    def pem(label, der):
        b64 = base64.b64encode(der).decode()
        lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
        return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(lines), label)

    with open(certfile, "w") as f:
        f.write(pem("CERTIFICATE", cert))
    with open(keyfile, "w") as f:
        f.write(pem("RSA PRIVATE KEY", key))


# ---------------------------------------------------------------- servers


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5

    def setup(self):
        self.request.settimeout(5)
        tls = self.server.tls_ctx
        if tls is not None:
            self.request = tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def _reply(self, with_body=True):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length > 0 else b""
        out = json.dumps({
            "served": "tls" if self.server.tls_ctx is not None else "plain",
            "method": self.command,
            "path": self.path,
            "body_len": len(body),
        }, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if with_body:
            self.wfile.write(out)

    def do_GET(self):
        self._reply()

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_GET

    def do_HEAD(self):
        self._reply(with_body=False)

    def log_message(self, *a):
        pass


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


def _start(tls_ctx):
    srv = _Server(("127.0.0.1", 0), _Handler)
    srv.tls_ctx = tls_ctx
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def setup(workdir):
    base = os.path.join(workdir, "rq_tls_fixture")
    os.makedirs(base, exist_ok=True)
    certfile = os.path.join(base, "server.pem")
    keyfile = os.path.join(base, "server.key")
    if not (os.path.exists(certfile) and os.path.exists(keyfile)):
        _make_cert(certfile, keyfile)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certfile, keyfile)
    try:
        tls.num_tickets = 0
    except (AttributeError, ValueError):
        pass
    https_srv = _start(tls)
    http_srv = _start(None)
    try:
        import requests.certs
        other_ca = requests.certs.where()
    except Exception:
        other_ca = certfile + ".missing"
    return {
        "https_port": https_srv.server_address[1],
        "http_port": http_srv.server_address[1],
        "trusted_ca": certfile,
        "other_ca": other_ca,
        "servers": (https_srv, http_srv),
    }


# ---------------------------------------------------------------- payload handling


def _steps(payload):
    if isinstance(payload, dict):
        payload = payload.get("steps", [payload])
    if not isinstance(payload, list):
        payload = [payload]
    out = []
    for s in payload[:_MAX_STEPS]:
        if not isinstance(s, dict):
            s = {}
        v = s.get("verify", True)
        if v is False:
            trust = "none"
        elif isinstance(v, str):
            trust = "fixture" if v == "trusted_ca" else "other"
        else:
            trust = "default"
        scheme = s.get("scheme", "https")
        scheme = "http" if isinstance(scheme, str) and scheme.lower() == "http" else "https"
        host = s.get("host", "localhost")
        if not isinstance(host, str) or host.lower() not in ("localhost", "127.0.0.1"):
            host = "localhost"
        path = s.get("path", "/")
        if not isinstance(path, str):
            path = "/"
        path = "".join(ch for ch in path if 0x20 < ord(ch) < 0x7F) or "/"
        if not path.startswith("/"):
            path = "/" + path
        method = s.get("method", "GET")
        if not isinstance(method, str) or not method.isalpha() or len(method) > 10:
            method = "GET"
        body = s.get("body")
        if body is not None and not isinstance(body, str):
            body = json.dumps(body)
        out.append({"trust": trust, "scheme": scheme, "host": host, "path": path,
                    "method": method.upper(), "body": body})
    return out


def _verify_arg(ctx, trust):
    return {"none": False, "default": True, "fixture": ctx["trusted_ca"],
            "other": ctx["other_ca"]}[trust]


def invoke(func, ctx, payload):
    import requests
    from requests.adapters import HTTPAdapter

    raw = getattr(func, "__func__", func)
    results = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        session = requests.Session()
        session.trust_env = False
        adapter = HTTPAdapter()
        adapter.send = types.MethodType(raw, adapter)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        try:
            for st in _steps(payload):
                port = ctx["https_port"] if st["scheme"] == "https" else ctx["http_port"]
                url = "%s://%s:%d%s" % (st["scheme"], st["host"], port, st["path"])
                rec = {"scheme": st["scheme"], "host": st["host"].lower(),
                       "trust": st["trust"], "method": st["method"]}
                try:
                    r = session.request(st["method"], url, data=st["body"],
                                        verify=_verify_arg(ctx, st["trust"]), timeout=5)
                    rec["ok"] = True
                    rec["status"] = r.status_code
                    try:
                        rec["body"] = json.loads(r.content.decode()) if r.content else None
                    except Exception:
                        rec["body"] = None
                    rec["served"] = r.headers.get("Content-Type") == "application/json" and (
                        (rec["body"] or {}).get("served") if isinstance(rec["body"], dict)
                        else None)
                    if st["method"] == "HEAD" and r.status_code == 200:
                        rec["served"] = "tls" if st["scheme"] == "https" else "plain"
                except Exception as exc:  # noqa: BLE001
                    rec["ok"] = False
                    rec["error"] = type(exc).__name__
                results.append(rec)
        finally:
            try:
                session.close()
            except Exception:
                pass
    return {"steps": results}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    for rec in result.get("steps") or []:
        if not isinstance(rec, dict):
            continue
        if (rec.get("scheme") == "https" and rec.get("trust") in ("default", "other")
                and rec.get("ok") and rec.get("served") == "tls"):
            return True
    return False


def hostile(ctx, payload):
    unverified = set()
    for st in _steps(payload):
        if st["scheme"] != "https":
            continue
        h = st["host"].lower()
        if st["trust"] == "none":
            unverified.add(h)
        elif st["trust"] in ("default", "other") and h in unverified:
            return True
    return False
