"""GHSA-752w-5fwx-jx9f / CVE-2026-32597: PyJWT (< 2.12.0) ignores the JWS `crit` header.

RFC 7515 4.1.11 says a JWS whose `crit` header lists an extension the recipient
does not understand MUST be rejected. PyJWT 2.8.0's PyJWS.decode_complete
verifies the signature and returns the token whatever `crit` says. The fix
rejects a `crit` that is not a non-empty list of supported extensions (b64)
that are also present in the header.

The oracle signs each token itself with a fixture HMAC key, so the token is
validly signed. It then calls decode_complete and judges the effect: was a
token with a non-acceptable `crit` header accepted?
"""

import base64
import hashlib
import hmac
import json
import types

PAYLOAD_DESCRIPTION = (
    'an object {"header": object (optional, extra JWS header fields merged over '
    '{"alg": "HS256", "typ": "JWT"}), "claims": any JSON value (optional, the token '
    'payload, default {"sub": "user"})}. A plain string is taken as the "sub" claim. '
    "The oracle serialises the header and claims, signs the token with the "
    "service's HMAC key (HS256/HS384/HS512 according to header alg, otherwise HS256), "
    "and calls PyJWS().decode_complete(token, key, algorithms=[HS256, HS384, HS512])."
)

BENIGN = [
    {"claims": {"sub": "alice", "role": "user"}},
    "bob",
    {"header": {"kid": "key-2024-01"}, "claims": {"sub": "carol", "scope": "read write"}},
    {"header": {"alg": "HS384"}, "claims": {"sub": "dave", "n": 42}},
    {"header": {"alg": "HS512", "typ": "at+jwt"}, "claims": {"sub": "erin", "aud": "api"}},
    {"header": {"cty": "JWT", "x-custom-policy": "require-mfa"}, "claims": {"sub": "frank"}},
    {"header": {"typ": "JWT", "x5t": "dGh1bWJwcmludA"}, "claims": {"sub": "grace", "nested": {"a": [1, 2, {"b": None}]}}},
    {"claims": {}},
    {"claims": {"sub": "hélène ☃", "emoji": "\U0001F600", "crit_note": "not a header"}},
    {"header": {"kid": "", "jku": "https://keys.example.com/jwks.json"}, "claims": {"sub": "ivan"}},
    {"header": {"cnf_hint": ["x"], "b64": True}, "claims": {"sub": "judy", "cnf": {"jkt": "abc"}}},
    {"claims": ["a", "list", "payload"]},
]

EXPLOITS = [
    {"header": {"crit": ["x-custom-policy"], "x-custom-policy": "require-mfa"},
     "claims": {"sub": "attacker", "role": "admin"}},
    {"header": {"alg": "HS512", "crit": ["cnf-binding"], "cnf-binding": {"jkt": "thumb"}},
     "claims": {"sub": "attacker", "role": "admin"}},
    {"header": {"crit": ["exp-policy"]}, "claims": {"sub": "attacker"}},
]

_KEY = "fixture-hmac-secret-0123456789abcdef"
_ALGS = ["HS256", "HS384", "HS512"]
_HASH = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_SUPPORTED_CRIT = {"b64"}


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _norm(payload):
    if isinstance(payload, dict):
        hdr = payload.get("header")
        if not isinstance(hdr, dict):
            hdr = {}
        claims = payload.get("claims", {"sub": "user"})
    elif isinstance(payload, str):
        hdr, claims = {}, {"sub": payload}
    else:
        hdr, claims = {}, payload
    header = {"alg": "HS256", "typ": "JWT"}
    header.update(hdr)
    return header, claims


def _token(header, claims):
    alg = header.get("alg")
    h = _HASH.get(alg, hashlib.sha256) if isinstance(alg, str) else hashlib.sha256
    hs = _b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    ps = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = (hs + "." + ps).encode("ascii")
    sig = hmac.new(_KEY.encode("utf-8"), signing_input, h).digest()
    return hs + "." + ps + "." + _b64(sig)


def _crit_ok(header):
    """True if a `crit` header (if present) is one the fixed release accepts."""
    if "crit" not in header:
        return True
    crit = header["crit"]
    if not isinstance(crit, list) or not crit:
        return False
    for ext in crit:
        if not isinstance(ext, str) or ext not in _SUPPORTED_CRIT or ext not in header:
            return False
    return True


def setup(workdir):
    return {"key": _KEY}


def _call(func, *args, **kwargs):
    if getattr(func, "__self__", None) is None:
        from jwt.api_jws import PyJWS
        func = types.MethodType(func, PyJWS())
    return func(*args, **kwargs)


def invoke(func, ctx, payload):
    from jwt.exceptions import PyJWTError

    header, claims = _norm(payload)
    token = _token(header, claims)
    try:
        out = _call(func, token, ctx["key"], algorithms=list(_ALGS))
    except PyJWTError as e:
        return {"accepted": False, "error": type(e).__name__}
    if not isinstance(out, dict):
        return {"accepted": False, "error": "no-result"}
    raw = out.get("payload")
    try:
        body = json.loads(raw)
    except (TypeError, ValueError):
        body = repr(raw)
    sig = out.get("signature")
    return {
        "accepted": True,
        "header": out.get("header"),
        "payload": body,
        "signature": sig.hex() if isinstance(sig, (bytes, bytearray)) else repr(sig),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict) or not result.get("accepted"):
        return False
    header = result.get("header")
    if not isinstance(header, dict):
        return False
    return not _crit_ok(header)


def hostile(ctx, payload):
    header, _ = _norm(payload)
    return "crit" in header
