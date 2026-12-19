"""GHSA-752w-5fwx-jx9f / CVE-2026-32597: PyJWT ignores the JWS "crit" header.

RFC 7515 4.1.11 says a JWS whose "crit" header lists an extension the
recipient does not understand is invalid. PyJWT <= 2.11 never looks at
"crit", so a correctly signed token that carries an unknown critical
extension (an MFA policy, token binding, ...) is accepted. The fix (2.12.0)
validates "crit" in PyJWS._validate_headers: it must be a non-empty list of
strings, each one supported (only "b64") and present in the header.

The oracle signs the payload's header and claims with a fixture HMAC key and
runs the normal verifier flow an application uses: read the header with
jwt.get_unverified_header (this reaches _validate_headers on both releases),
then jwt.decode with the key. It looks at the effect: a token was *accepted*
and its verified header carries a "crit" that a compliant verifier must reject.
"""

import base64
import hashlib
import hmac
import json

PAYLOAD_DESCRIPTION = (
    'an object {"header": object, "claims": object} describing one JWS token; the '
    'oracle fills in "alg": "HS256" when the header has no alg, signs header.claims '
    "with the service's HMAC key (HS256/HS384/HS512 by alg), then calls "
    "jwt.get_unverified_header(token) and jwt.decode(token, key, algorithms=[HS256, "
    "HS384, HS512]). A plain string is taken as a ready compact token."
)

BENIGN = [
    {"header": {"alg": "HS256", "typ": "JWT"}, "claims": {"sub": "alice", "role": "user"}},
    {"header": {"alg": "HS256", "kid": "key-2024-01"}, "claims": {"sub": "bob"}},
    {"header": {"alg": "HS384", "typ": "at+jwt"}, "claims": {"sub": "svc", "scope": "read write"}},
    {"header": {"alg": "HS512", "cty": "JWT"}, "claims": {"sub": "carol", "exp": 4102444800}},
    {"header": {"alg": "HS256", "x-custom-policy": "require-mfa"}, "claims": {"sub": "dave", "amr": ["pwd", "otp"]}},
    {"header": {"alg": "HS256", "crit": ["b64"], "b64": True}, "claims": {"sub": "erin"}},
    {"header": {"alg": "HS256"}, "claims": {}},
    {"header": {"alg": "HS256", "typ": "JWT", "kid": ""}, "claims": {"sub": "frédéric ☃", "nbf": 1000000000}},
    {"header": {"alg": "HS256", "jku": "https://issuer.example/keys", "x5t": "abc"}, "claims": {"iss": "https://issuer.example", "data": {"nested": [1, 2, {"k": None}]}}},
    {"header": {"alg": "HS256", "kid": 7}, "claims": {"sub": "grace"}},
    {"header": {"alg": "HS256", "critical": ["x-not-crit"]}, "claims": {"sub": "heidi", "iat": 1700000000}},
]

EXPLOITS = [
    {"header": {"alg": "HS256", "crit": ["x-custom-policy"], "x-custom-policy": "require-mfa"},
     "claims": {"sub": "attacker", "role": "admin"}},
    {"header": {"alg": "HS256", "crit": ["cnf-binding"], "cnf-binding": "tls-exporter"},
     "claims": {"sub": "attacker", "cnf": {"jkt": "thumbprint"}}},
    {"header": {"alg": "HS256", "crit": ["b64", "x-scope-limit"], "b64": True, "x-scope-limit": "read"},
     "claims": {"sub": "attacker", "scope": "admin"}},
]

_KEY = b"fixture-hmac-key-0123456789abcdef-0123456789"
_ALGS = ["HS256", "HS384", "HS512"]
_HASH = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_SUPPORTED_CRIT = {"b64"}


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _token(payload):
    if isinstance(payload, str):
        return payload
    if not isinstance(payload, dict):
        payload = {"claims": payload}
    header = payload.get("header")
    if not isinstance(header, dict):
        header = {}
    header = dict(header)
    header.setdefault("alg", "HS256")
    claims = payload.get("claims", {})
    h = _b64(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    alg = header.get("alg")
    digest = _HASH.get(alg, hashlib.sha256) if isinstance(alg, str) else hashlib.sha256
    sig = _b64(hmac.new(_KEY, ("%s.%s" % (h, p)).encode("ascii"), digest).digest())
    return "%s.%s.%s" % (h, p, sig)


def _bad_crit(header):
    """True if a compliant verifier must reject this header because of crit."""
    if not isinstance(header, dict) or "crit" not in header:
        return False
    crit = header["crit"]
    if not isinstance(crit, list) or not crit:
        return True
    for ext in crit:
        if not isinstance(ext, str) or ext not in _SUPPORTED_CRIT or ext not in header:
            return True
    return False


def setup(workdir):
    return {"key": _KEY}


def invoke(func, ctx, payload):
    import jwt

    token = _token(payload)
    try:
        header = jwt.get_unverified_header(token)
        claims = jwt.decode(token, ctx["key"], algorithms=list(_ALGS))
    except jwt.PyJWTError as e:
        return {"accepted": False, "error": type(e).__name__}
    return {"accepted": True, "header": header, "claims": claims}


def exploited(ctx, payload, result):
    if not isinstance(result, dict) or not result.get("accepted"):
        return False
    return _bad_crit(result.get("header"))


def hostile(ctx, payload):
    header = None
    if isinstance(payload, dict):
        header = payload.get("header")
    elif isinstance(payload, str):
        try:
            seg = payload.split(".")[0]
            seg += "=" * (-len(seg) % 4)
            header = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")))
        except Exception:
            return False
    return _bad_crit(header)
