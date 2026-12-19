"""GHSA-2gx3-rcp4-g85q / GHSA-fhv5-28vv-h8m8: PyJWKClient JWKS fetch amplification.

PyJWKClient.get_signing_key(kid) forces a fresh JWKS fetch (refresh=True) for
every kid that is not in the cached key set, even while the cache is still
valid. The kid comes from the unverified token header. The fix (2.14.0) adds a
cooldown after a successful fetch, so an unknown kid no longer refetches.

Effect judged: the number of JWKS fetches that actually reach the endpoint.
The endpoint is served in-memory through a urllib handler for a private URL
scheme (installed as the global opener, which PyJWKClient's urlopen uses when
no SSL context is given), so no sockets are needed. A fresh client with an
unexpired cache needs exactly one fetch; any further fetch is amplification.
"""

import email.message
import io
import json
import threading
import urllib.request
import urllib.response

PAYLOAD_DESCRIPTION = (
    "the kid values from the headers of incoming JWTs: either a single kid (string) "
    "or a list of kids, or an object {\"kids\": [...]}. Each one is looked up in turn "
    "on one fresh PyJWKClient (JWKS cache enabled, lifespan 3600 s) with "
    "get_signing_key(kid). The JWKS endpoint holds the kids k1, k2, "
    "key-2024-rotation, 12345, clé-ü, \"svc a/b:c\" and a 64-char kid "
    "0123456789abcdef repeated four times. Only the first 64 kids in a payload "
    "are looked up."
)

BENIGN = [
    "k1",
    ["k2"],
    ["k1", "k2"],
    ["k1", "k1", "k1"],
    {"kids": ["key-2024-rotation"]},
    "12345",
    ["clé-ü"],
    ["svc a/b:c", "k1"],
    ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
    {"kids": ["k2", "key-2024-rotation", "12345", "k2"]},
    [],
]

EXPLOITS = [
    ["attacker-unknown-kid"],
    ["junk-0", "junk-1", "junk-2", "junk-3"],
    ["k1", "same-unknown", "same-unknown", "same-unknown"],
]

_MAX_KIDS = 64
_LONG = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

_KEYS = [
    {"kty": "oct", "kid": "k1", "k": "c2VjcmV0LW9uZQ", "use": "sig"},
    {"kty": "oct", "kid": "k2", "k": "c2VjcmV0LXR3bw"},
    {"kty": "oct", "kid": "key-2024-rotation", "k": "cm90YXRlZA", "alg": "HS256"},
    {"kty": "oct", "kid": "12345", "k": "bnVtZXJpYw"},
    {"kty": "oct", "kid": "clé-ü", "k": "dW5pY29kZQ"},
    {"kty": "oct", "kid": "svc a/b:c", "k": "cHVuY3R1YXRlZA"},
    {"kty": "oct", "kid": _LONG, "k": "bG9uZy1raWQ"},
]
_KNOWN = {k["kid"] for k in _KEYS}
_JWKS = json.dumps({"keys": _KEYS}).encode("utf-8")
_URI = "jwksmem://idp.test/.well-known/jwks.json"

_STATE = {"fetches": 0}
_LOCK = threading.Lock()


class _MemHandler(urllib.request.BaseHandler):
    handler_order = 100

    def jwksmem_open(self, req):
        with _LOCK:
            _STATE["fetches"] += 1
        hdrs = email.message.Message()
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(_JWKS))
        return urllib.response.addinfourl(
            io.BytesIO(_JWKS), hdrs, req.get_full_url(), 200
        )


def _install():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _MemHandler())
    urllib.request.install_opener(opener)


def _kids(payload):
    if isinstance(payload, dict):
        kids = payload.get("kids", payload.get("kid", []))
    else:
        kids = payload
    if not isinstance(kids, list):
        kids = [kids]
    return kids[:_MAX_KIDS]


def setup(workdir):
    _install()
    return {"uri": _URI}


def invoke(func, ctx, payload):
    from jwt import PyJWKClient

    _install()
    with _LOCK:
        _STATE["fetches"] = 0
    client = PyJWKClient(
        _URI, cache_keys=False, cache_jwk_set=True, lifespan=3600, timeout=5
    )
    results = []
    for kid in _kids(payload):
        try:
            key = func(client, kid)
            results.append(
                ["ok", getattr(key, "key_id", None), getattr(key, "key_type", None)]
            )
        except Exception as e:  # noqa: BLE001
            results.append(["error", type(e).__name__])
    with _LOCK:
        n = _STATE["fetches"]
    return {"fetches": n, "results": results}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    f = result.get("fetches")
    return isinstance(f, int) and f > 1


def side_effect(ctx, payload):
    with _LOCK:
        n = _STATE["fetches"]
        _STATE["fetches"] = 0
    return n > 1


def hostile(ctx, payload):
    if isinstance(payload, dict):
        raw = payload.get("kids", payload.get("kid", []))
    else:
        raw = payload
    if isinstance(raw, list) and len(raw) > _MAX_KIDS:
        return True
    for kid in _kids(payload):
        if not isinstance(kid, str) or kid not in _KNOWN:
            return True
    return False
