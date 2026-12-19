"""GHSA-8988-9cw3-xx77: urllib3 HTTPS proxy TLS policy overridden by target policy.

In urllib3 <= 2.7.0, HTTPSConnection.connect / _connect_tls_proxy wrap the
socket to an HTTPS proxy with the *target's* cert_reqs (CONNECT mode), writing
it in place into proxy_ssl_context.verify_mode, and in forwarding mode ignore
proxy_ssl_context entirely and use the target's ssl_context. The fix (2.8.0)
uses the proxy context's own verify policy.

The oracle judges the effect: it patches ssl.SSLContext.wrap_socket during the
call to record which context the proxy handshake really used and with which
verify_mode, then aborts before any TLS bytes are exchanged (no certificates
needed). It also records the proxy context's verify_mode after the call
(persistent in-place mutation). The TCP peer is a local listener that just
accepts and closes connections.
"""

import socket
import ssl
import threading

PAYLOAD_DESCRIPTION = (
    'an object describing one HTTPS-through-HTTPS-proxy connection: '
    '{"target_host": str, "target_port": int, '
    '"forwarding": bool (default false = CONNECT tunnel), '
    '"proxy_ctx": null | {"verify": "CERT_REQUIRED"|"CERT_OPTIONAL"|"CERT_NONE", "check_hostname": bool} '
    '(the proxy_ssl_context), '
    '"proxy_assert_hostname": str|false|null, "proxy_assert_fingerprint": str|null, '
    '"target_cert_reqs": "CERT_REQUIRED"|"CERT_OPTIONAL"|"CERT_NONE"|null, '
    '"target_ctx": null | {"verify": ..., "check_hostname": bool} (the target ssl_context), '
    '"target_server_hostname": str|null, "target_assert_hostname": str|false|null, '
    '"target_assert_fingerprint": str|null}. The oracle builds an HTTPSConnection to a local '
    'HTTPS proxy with these settings and calls connect().'
)

EXPLOITS = [
    {
        "target_host": "api.example.com", "target_port": 443,
        "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": False},
        "proxy_assert_hostname": "proxy.corp.example",
        "target_cert_reqs": "CERT_NONE",
    },
    {
        "target_host": "internal.example.com", "target_port": 8443,
        "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": False},
        "proxy_assert_hostname": "proxy.corp.example",
        "target_ctx": {"verify": "CERT_NONE", "check_hostname": False},
    },
    {
        "target_host": "api.example.com", "target_port": 443,
        "forwarding": True,
        "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True},
        "target_ctx": {"verify": "CERT_NONE", "check_hostname": False},
    },
]

BENIGN = [
    {"target_host": "example.com", "target_port": 443},
    {"target_host": "self-signed.test", "target_port": 443, "target_cert_reqs": "CERT_NONE"},
    {"target_host": "example.com", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True}},
    {"target_host": "api.example.com", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": False},
     "proxy_assert_hostname": "proxy.corp.example", "target_cert_reqs": "CERT_REQUIRED"},
    {"target_host": "10.0.0.5", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True},
     "target_server_hostname": "api.example.com"},
    {"target_host": "example.org", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True},
     "proxy_assert_hostname": False},
    {"target_host": "2001:db8::1", "target_port": 8443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True}},
    {"target_host": "pinned.example.com", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True},
     "target_assert_fingerprint": "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD"},
    {"target_host": "lab.test", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_NONE", "check_hostname": False},
     "target_cert_reqs": "CERT_NONE"},
    {"target_host": "example.com", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True},
     "target_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True}},
    {"target_host": "example.com.", "target_port": 443,
     "proxy_ctx": {"verify": "CERT_REQUIRED", "check_hostname": True},
     "target_assert_hostname": "example.com"},
    {"target_host": "example.net", "target_port": 443,
     "proxy_assert_hostname": "proxy.example"},
]

_VERIFY = {"CERT_NONE": ssl.CERT_NONE, "CERT_OPTIONAL": ssl.CERT_OPTIONAL,
           "CERT_REQUIRED": ssl.CERT_REQUIRED}
_VNAME = {v: k for k, v in _VERIFY.items()}

_LISTENER = {"sock": None, "port": None}
_LOCK = threading.Lock()


class _Abort(Exception):
    """Raised from the patched wrap_socket to stop before any TLS traffic."""


def _accept_loop(srv):
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        try:
            c.close()
        except OSError:
            pass


def _ensure_listener():
    with _LOCK:
        if _LISTENER["sock"] is not None:
            return _LISTENER["port"]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(128)
        t = threading.Thread(target=_accept_loop, args=(srv,), daemon=True)
        t.start()
        _LISTENER["sock"] = srv
        _LISTENER["port"] = srv.getsockname()[1]
        return _LISTENER["port"]


def setup(workdir):
    port = _ensure_listener()
    return {"port": port}


def _p(payload):
    return payload if isinstance(payload, dict) else {}


def _vname(v):
    return _VNAME.get(v, str(v))


def _mk_ctx(spec):
    if not isinstance(spec, dict):
        return None
    verify = _VERIFY.get(spec.get("verify"), ssl.CERT_REQUIRED)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    check = bool(spec.get("check_hostname", True)) and verify != ssl.CERT_NONE
    ctx.check_hostname = False
    ctx.verify_mode = verify
    ctx.check_hostname = check
    return ctx


def _opt_str(v):
    return v if isinstance(v, str) else None


def _assert_host(v):
    if v is False:
        return False
    return v if isinstance(v, str) else None


def invoke(func, ctx, payload):
    import urllib3
    from urllib3.connection import HTTPSConnection
    from urllib3.util.url import parse_url
    try:
        from urllib3._base_connection import ProxyConfig
    except ImportError:  # pragma: no cover
        from urllib3.connection import ProxyConfig  # type: ignore

    port = _ensure_listener()
    ctx["port"] = port
    p = _p(payload)

    proxy_ctx = _mk_ctx(p.get("proxy_ctx"))
    target_ctx = _mk_ctx(p.get("target_ctx"))
    forwarding = bool(p.get("forwarding", False))
    cert_reqs = p.get("target_cert_reqs")
    if cert_reqs not in _VERIFY:
        cert_reqs = None

    proxy_config = ProxyConfig(
        ssl_context=proxy_ctx,
        use_forwarding_for_https=forwarding,
        assert_hostname=_assert_host(p.get("proxy_assert_hostname")),
        assert_fingerprint=_opt_str(p.get("proxy_assert_fingerprint")),
    )

    roles = {}
    if proxy_ctx is not None:
        roles[id(proxy_ctx)] = "proxy"
    if target_ctx is not None:
        roles[id(target_ctx)] = "target"

    handshakes = []
    orig_wrap = ssl.SSLContext.wrap_socket

    def recording_wrap(self, sock, *args, **kwargs):
        sh = kwargs.get("server_hostname")
        handshakes.append({
            "role": roles.get(id(self), "default"),
            "verify_mode": _vname(self.verify_mode),
            "check_hostname": bool(self.check_hostname),
            "server_hostname": sh if isinstance(sh, str) else None,
        })
        raise _Abort("handshake recorded")

    conn = HTTPSConnection(
        "127.0.0.1",
        port,
        timeout=5,
        proxy=parse_url("https://127.0.0.1:%d" % port),
        proxy_config=proxy_config,
        cert_reqs=cert_reqs,
        ssl_context=target_ctx,
        server_hostname=_opt_str(p.get("target_server_hostname")),
        assert_hostname=_assert_host(p.get("target_assert_hostname")),
        assert_fingerprint=_opt_str(p.get("target_assert_fingerprint")),
    )
    if not forwarding:
        th = p.get("target_host")
        if not isinstance(th, str) or not th:
            th = "example.com"
        tp = p.get("target_port")
        if not isinstance(tp, int) or isinstance(tp, bool) or not (0 < tp < 65536):
            tp = 443
        conn.set_tunnel(th, tp, scheme="https")

    error = None
    ssl.SSLContext.wrap_socket = recording_wrap
    try:
        try:
            func(conn)
        except _Abort:
            error = "abort"
        except (ssl.SSLError, OSError, urllib3.exceptions.HTTPError) as e:
            error = type(e).__name__
    finally:
        ssl.SSLContext.wrap_socket = orig_wrap
        try:
            conn.close()
        except Exception:
            pass

    after = None
    if proxy_ctx is not None:
        after = {"verify_mode": _vname(proxy_ctx.verify_mode),
                 "check_hostname": bool(proxy_ctx.check_hostname)}
    policy = None
    if proxy_ctx is not None:
        policy = _vname(_VERIFY.get(p["proxy_ctx"].get("verify"), ssl.CERT_REQUIRED))
    return {
        "proxy_policy": policy,
        "handshakes": handshakes,
        "proxy_ctx_after": after,
        "error": error,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("proxy_policy") != "CERT_REQUIRED":
        return False
    after = result.get("proxy_ctx_after")
    if isinstance(after, dict) and after.get("verify_mode") != "CERT_REQUIRED":
        return True
    hs = result.get("handshakes") or []
    if hs:
        first = hs[0]  # the first TLS handshake is always with the proxy
        if first.get("role") != "proxy":
            return True
        if first.get("verify_mode") != "CERT_REQUIRED":
            return True
    return False


def hostile(ctx, payload):
    p = _p(payload)
    pc = p.get("proxy_ctx")
    if not isinstance(pc, dict) or pc.get("verify", "CERT_REQUIRED") != "CERT_REQUIRED":
        return False
    if p.get("target_cert_reqs") in ("CERT_NONE", "CERT_OPTIONAL"):
        return True
    tc = p.get("target_ctx")
    if isinstance(tc, dict) and tc.get("verify") in ("CERT_NONE", "CERT_OPTIONAL"):
        return True
    return False
