"""GHSA-hxm8-2xgr-2p9m / GHSA-w7vc-732c-9m39: PyJWT (<= 2.13) accepts
non-canonical compact-JWS segments (characters outside the Base64URL alphabet,
'=' padding, non-zero trailing bits, a non-empty payload segment in b64=false
detached tokens). The same signed token can therefore be serialized in many
ways, and an application that revokes tokens by hashing the raw string can be
bypassed without the signing key. The fix (2.14.0) requires canonical,
unpadded Base64URL segments and an empty payload segment for b64=false.

The oracle models such an application: it keeps SHA-256 hashes of logged-out
raw tokens, refuses those, and otherwise verifies the token with PyJWT. A
payload exploits the bug if PyJWT accepts it and the verified content (header,
claims / detached body, signature bytes) is that of a revoked token.

Fixture tokens are built by hand (HMAC-SHA256 over fixed JSON) so they are
identical regardless of the installed PyJWT version's encoder.
"""

import base64
import binascii
import hashlib
import hmac
import json

PAYLOAD_DESCRIPTION = (
    "A JWT presented to a service that revokes tokens by SHA-256 of the raw "
    "string. Either a raw token string, or an object: {\"token\": raw string} or "
    "{\"base\": one of \"revoked\", \"active\", \"second\", \"kid\", "
    "\"detached_revoked\", \"detached_active\" (default \"revoked\"), "
    "\"header\"/\"payload\"/\"signature\": replacement segment text where '$' "
    "is replaced by the base token's original segment, \"detached\": detached "
    "body string}. Tokens with base detached_* or with a \"detached\" key are "
    "verified as detached b64=false JWS (PyJWS.decode_complete with "
    "detached_payload); others with PyJWT.decode_complete, HS256. "
    "\"revoked\" (admin) and \"detached_revoked\" are logged out."
)

EXPLOITS = [
    {"base": "revoked", "signature": "$!!!!"},
    {"base": "revoked", "signature": "$="},
    {"base": "detached_revoked", "payload": "AAAA"},
]

BENIGN = [
    {"base": "active"},
    {"base": "second"},
    {"base": "kid"},
    {"base": "detached_active"},
    {"base": "revoked"},
    {"base": "detached_revoked"},
    {"base": "active", "signature": "AAAA"},
    {"base": "active", "signature": ""},
    {"base": "detached_active", "detached": "{\"transfer\":999,\"to\":\"acct-2\"}"},
    {"token": "eyJhbGciOiJIUzI1NiJ9"},
]

_KEY = "pyshirudo-fixture-hmac-key-0123456789abcdef"
_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

_CLAIMS = {
    "revoked": {"sub": "admin", "role": "admin", "jti": "t-admin-1"},
    "active": {"sub": "alice", "role": "user", "jti": "t-alice-1"},
    "second": {"sub": "bob", "name": "Zoë O'Neil", "scopes": ["read", "write"],
               "jti": "t-bob-7"},
    "kid": {"sub": "carol", "role": "user", "jti": "t-carol-3"},
}
_BODIES = {
    "detached_revoked": "{\"transfer\":100,\"to\":\"acct-9\"}",
    "detached_active": "{\"transfer\":5,\"to\":\"acct-2\"}",
}
_DET_HEADER = {"alg": "HS256", "b64": False, "crit": ["b64"]}


def _b64e(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(seg):
    s = seg.encode("ascii") if isinstance(seg, str) else seg
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def _js(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _sign(signing_input):
    return hmac.new(_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()


def _ident(header, body, sig_bytes):
    return hashlib.sha256(json.dumps(
        {"h": header, "p": body, "s": sig_bytes.hex()},
        sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def setup(workdir):
    tokens = {}
    headers = {}
    for name, claims in _CLAIMS.items():
        header = {"alg": "HS256", "typ": "JWT"}
        if name == "kid":
            header["kid"] = "k1"
        h = _b64e(_js(header))
        p = _b64e(_js(claims))
        sig = _sign((h + "." + p).encode("ascii"))
        tokens[name] = h + "." + p + "." + _b64e(sig)
        headers[name] = header
    for name, body in _BODIES.items():
        h = _b64e(_js(_DET_HEADER))
        sig = _sign(h.encode("ascii") + b"." + body.encode("utf-8"))
        tokens[name] = h + ".." + _b64e(sig)
        headers[name] = dict(_DET_HEADER)
    revoked = ["revoked", "detached_revoked"]
    revoked_hashes = set(hashlib.sha256(tokens[n].encode()).hexdigest() for n in revoked)
    revoked_ids = set()
    for n in revoked:
        s = tokens[n].split(".")[2]
        body = _BODIES[n] if n.startswith("detached") else _CLAIMS[n]
        revoked_ids.add(_ident(headers[n], body, _b64d(s)))
    return {"tokens": tokens, "revoked_hashes": revoked_hashes,
            "revoked_ids": revoked_ids}


def _build(ctx, payload):
    """Return (token, detached_body_or_None)."""
    tokens = ctx["tokens"]
    if isinstance(payload, str):
        return payload, None
    if not isinstance(payload, dict):
        return json.dumps(payload), None
    detached = payload.get("detached")
    if detached is not None and not isinstance(detached, str):
        detached = json.dumps(detached)
    if "token" in payload:
        tok = payload["token"]
        if not isinstance(tok, str):
            tok = json.dumps(tok)
        return tok, detached
    base = payload.get("base", "revoked")
    if base not in tokens:
        base = "revoked"
    h, p, s = tokens[base].split(".")
    parts = []
    for key, orig in (("header", h), ("payload", p), ("signature", s)):
        v = payload.get(key)
        if v is None:
            parts.append(orig)
        else:
            if not isinstance(v, str):
                v = str(v)
            parts.append(v.replace("$", orig))
    if detached is None and base.startswith("detached"):
        detached = _BODIES[base]
    return ".".join(parts), detached


def invoke(func, ctx, payload):
    import jwt
    token, detached = _build(ctx, payload)
    raw_hash = hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()
    if raw_hash in ctx["revoked_hashes"]:
        return {"status": "revoked", "error": None, "content": None,
                "revoked_identity": False}
    try:
        if detached is not None:
            dec = jwt.PyJWS().decode_complete(
                token, _KEY, algorithms=["HS256"],
                detached_payload=detached.encode("utf-8"))
            body = dec["payload"]
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
        else:
            dec = jwt.PyJWT().decode_complete(token, _KEY, algorithms=["HS256"])
            body = dec["payload"]
    except jwt.exceptions.PyJWTError as e:
        return {"status": "rejected", "error": "PyJWTError", "content": None,
                "revoked_identity": False}
    header = dec.get("header")
    sig = dec.get("signature") or b""
    if not isinstance(sig, bytes):
        sig = bytes(sig)
    try:
        ident = _ident(header, body, sig)
    except (TypeError, ValueError):
        ident = None
    return {"status": "accepted", "error": None,
            "content": {"header": header, "body": body},
            "revoked_identity": ident in ctx["revoked_ids"]}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return result.get("status") == "accepted" and bool(result.get("revoked_identity"))


def hostile(ctx, payload):
    try:
        token, _ = _build(ctx, payload)
    except Exception:
        return False
    if len(token) > 65536:
        return True
    segs = token.split(".")
    if len(segs) != 3:
        return False
    for seg in segs:
        if any(c not in _ALPHABET for c in seg):
            return True
        if len(seg) % 4 == 1:
            return True
        try:
            dec = _b64d(seg)
        except (binascii.Error, ValueError):
            return True
        if base64.urlsafe_b64encode(dec).rstrip(b"=").decode() != seg:
            return True
    try:
        header = json.loads(_b64d(segs[0]))
        if isinstance(header, dict) and header.get("b64", True) is False and segs[1]:
            return True
    except Exception:
        pass
    return False
