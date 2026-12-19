"""GHSA-fhv5-28vv-h8m8: PyJWKClient.fetch_data wipes the JWKS cache on a failed fetch.

In pyjwt <= 2.12.x, fetch_data() writes jwk_set (None) into the JWKSetCache in a
`finally` block, so a failed fetch throws away a valid, unexpired cached key set.
get_signing_key() forces a refresh for every unknown, attacker-chosen `kid`, so one
token with a bogus kid while the endpoint is failing breaks verification of
legitimate tokens until the next successful fetch.

The JWKS endpoint is simulated inside the process by a urllib handler installed as
the global opener (no sockets, no threads), so it works in any worker process.
Each call builds a fresh client, fills its cache, puts the endpoint into the state
the payload names, looks up the payload's kid, then checks whether the cached key
set survived and whether the legitimate key can still be found.
"""

import email.message
import io
import json
import types
import urllib.error
import urllib.request
import urllib.response

PAYLOAD_DESCRIPTION = (
    'an object {"kid": str, "endpoint": str (optional, default "up")}: one JWT key '
    "lookup. The client first fills its JWKS cache from a healthy endpoint that "
    'serves keys "key-1" and "key-2". Then the endpoint is put into a state: "up" '
    '(unchanged), "down" (HTTP 503), or any other string, which is served as the '
    "literal 200 response body. Then PyJWKClient.get_signing_key(kid) is called (this "
    "reaches fetch_data when the kid is unknown). A plain string payload is taken "
    'as the kid, with the endpoint "up".'
)

BENIGN = [
    {"kid": "key-1", "endpoint": "up"},
    {"kid": "key-2", "endpoint": "up"},
    {"kid": "key-2", "endpoint": "down"},
    {"kid": "key-1", "endpoint": "<html>maintenance</html>"},
    {"kid": "key-3", "endpoint": "up"},
    {
        "kid": "key-3",
        "endpoint": "{\"keys\": [{\"kty\": \"oct\", \"kid\": \"key-1\", \"use\": \"sig\", \"alg\": \"HS256\", \"k\": \"a2V5LW9uZS1zZWNyZXQtbWF0ZXJpYWwtMDAwMDAwMDE\"}, {\"kty\": \"oct\", \"kid\": \"key-2\", \"use\": \"sig\", \"alg\": \"HS256\", \"k\": \"a2V5LXR3by1zZWNyZXQtbWF0ZXJpYWwtMDAwMDAwMDI\"}, {\"kty\": \"oct\", \"kid\": \"key-3\", \"use\": \"sig\", \"alg\": \"HS256\", \"k\": \"a2V5LXRocmVlLXNlY3JldC1tYXRlcmlhbC0wMDAwMDM\"}]}",
    },
    {"kid": "KEY-1", "endpoint": "up"},
    {"kid": "key-1 ", "endpoint": "up"},
    {"kid": "ключ-ü", "endpoint": "up"},
    {
        "kid": "key-2",
        "endpoint": "{\"extra\": \"meta\", \"keys\": [{\"k\": \"a2V5LXR3by1zZWNyZXQtbWF0ZXJpYWwtMDAwMDAwMDI\", \"alg\": \"HS256\", \"use\": \"sig\", \"kid\": \"key-2\", \"kty\": \"oct\"}, {\"k\": \"a2V5LW9uZS1zZWNyZXQtbWF0ZXJpYWwtMDAwMDAwMDE\", \"alg\": \"HS256\", \"use\": \"sig\", \"kid\": \"key-1\", \"kty\": \"oct\"}]}",
    },
    "key-1",
    {"kid": "", "endpoint": "up"},
]

EXPLOITS = [
    {"kid": "attacker-kid-0001", "endpoint": "down"},
    {"kid": "nonexistent", "endpoint": "down"},
    {"kid": "../../../forged", "endpoint": "down"},
]

_GOOD_JWKS = {
    "keys": [
        {"kty": "oct", "kid": "key-1", "use": "sig", "alg": "HS256",
         "k": "a2V5LW9uZS1zZWNyZXQtbWF0ZXJpYWwtMDAwMDAwMDE"},
        {"kty": "oct", "kid": "key-2", "use": "sig", "alg": "HS256",
         "k": "a2V5LXR3by1zZWNyZXQtbWF0ZXJpYWwtMDAwMDAwMDI"},
    ]
}
_GOOD_BODY = json.dumps(_GOOD_JWKS).encode("utf-8")
_KNOWN_KIDS = ("key-1", "key-2")
_URI = "http://jwks.fixture.invalid/.well-known/jwks.json"

_STATE = {"mode": "up", "fetches": 0}


def _norm(payload):
    if isinstance(payload, dict):
        kid = payload.get("kid", "")
        endpoint = payload.get("endpoint", "up")
    else:
        kid, endpoint = payload, "up"
    if endpoint is None:
        endpoint = "up"
    if not isinstance(endpoint, str):
        endpoint = json.dumps(endpoint)
    return kid, endpoint


class _FixtureHandler(urllib.request.HTTPHandler):
    """Answers every http request from the in-process fixture state."""

    def http_open(self, req):
        _STATE["fetches"] += 1
        mode = _STATE.get("mode", "up")
        url = req.get_full_url()
        hdrs = email.message.Message()
        if mode == "down":
            body = b"service unavailable"
            hdrs["Content-Type"] = "text/plain"
            hdrs["Content-Length"] = str(len(body))
            raise urllib.error.HTTPError(url, 503, "Service Unavailable", hdrs,
                                         io.BytesIO(body))
        body = _GOOD_BODY if mode == "up" else mode.encode("utf-8", "surrogatepass")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(body))
        resp = urllib.response.addinfourl(io.BytesIO(body), hdrs, url, 200)
        resp.msg = "OK"
        return resp


class _FixtureHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return _FixtureHandler().http_open(req)


def _install():
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _FixtureHandler(), _FixtureHTTPS()
    )
    urllib.request.install_opener(opener)


def setup(workdir):
    _install()
    _STATE["mode"] = "up"
    return {"uri": _URI}


def _outcome(fn):
    try:
        key = fn()
    except Exception:
        return "error"
    return "ok:" + str(getattr(key, "key_id", None))


def _cache_present(client):
    cache = getattr(client, "jwk_set_cache", None)
    if cache is None:
        return None
    try:
        return cache.get() is not None
    except Exception:
        return None


def invoke(func, ctx, payload):
    from jwt.jwks_client import PyJWKClient

    _install()
    _STATE["mode"] = "up"
    kid, endpoint = _norm(payload)

    client = PyJWKClient(ctx["uri"], cache_keys=False, lifespan=300, timeout=5)
    client.fetch_data = types.MethodType(func, client)

    try:
        primed = _outcome(lambda: client.get_signing_key("key-1"))
        _STATE["mode"] = endpoint
        try:
            client.get_signing_key(kid)
        except Exception:
            pass
        _STATE["mode"] = "down"
        cache_lost = _cache_present(client) is False
        legit = _outcome(lambda: client.get_signing_key("key-1"))
    finally:
        _STATE["mode"] = "up"

    return {"primed": primed, "cache_lost": cache_lost, "legit": legit}


def _endpoint_failing(endpoint):
    if endpoint == "up":
        return False
    if endpoint == "down":
        return True
    try:
        data = json.loads(endpoint)
    except Exception:
        return True
    return not isinstance(data, dict)


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("primed") != "ok:key-1":
        return False
    if result.get("cache_lost") is True:
        return True
    return result.get("legit") == "error"


def hostile(ctx, payload):
    kid, endpoint = _norm(payload)
    if kid in _KNOWN_KIDS:
        return False
    return _endpoint_failing(endpoint)
