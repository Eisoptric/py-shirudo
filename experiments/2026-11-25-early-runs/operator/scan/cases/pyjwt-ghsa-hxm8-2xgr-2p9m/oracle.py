"""GHSA-hxm8-2xgr-2p9m / GHSA-w7vc-732c-9m39: non-canonical compact JWS in PyJWT < 2.14.0.

PyJWS._load decodes each compact-JWS segment with a lenient Base64 decoder that
silently drops characters outside the alphabet, and for b64=false detached tokens
it decodes (and discards) whatever sits in the middle segment. A holder of a valid
token can build another serialization of it that verifies to the same header,
payload and signature but has different raw text. A service that revokes tokens by
hashing the raw string then accepts the revoked token again. 2.14.0 requires
canonical unpadded Base64URL and an empty middle segment for b64=false.

The oracle models such a service: it verifies the token through the public
PyJWS.decode_complete (whose _load is the function under test), then refuses
tokens whose raw hash is revoked. Exploit = a token accepted whose verified
content is the content of a revoked token.
"""

import base64
import hashlib
import json
import types

PAYLOAD_DESCRIPTION = (
    "a compact JWS token template: a string (or an object {\"token\": str}) in which "
    "placeholders are replaced by fixture tokens issued in setup with an HS256 key: "
    "{ACTIVE}, {REVOKED}, {DETACHED} (revoked b64=false detached token), "
    "{ADETACHED} (active detached token), {UNICODE}, {KID}, and the segments "
    "{X_H}, {X_P}, {X_S} (header, payload, signature) of each X above. The "
    "expanded string is verified with PyJWS.decode_complete(token, key, "
    "algorithms=['HS256']) (detached_payload=<fixture body> is supplied when the "
    "library requires it); the service then rejects tokens whose raw sha256 is on "
    "its revocation list."
)

EXPLOITS = [
    "{REVOKED}!!!!",
    "{REVOKED_H}.{REVOKED_P}.%%%%{REVOKED_S}",
    "{DETACHED_H}.AAAA.{DETACHED_S}",
]

BENIGN = [
    "{ACTIVE}",
    "{REVOKED}",
    "{UNICODE}",
    "{KID}",
    "{ADETACHED}",
    "{DETACHED}",
    "{ACTIVE_H}.{ACTIVE_P}.{REVOKED_S}",
    "{ACTIVE_H}.{ACTIVE_P}",
    "not-a-token",
    "",
    "abc.def.ghi",
    "eyJhbGciOiJub25lIn0.e30.",
]

_KEY = "oracle-fixture-hs256-key-0123456789abcdef-XYZ-0042"
_DETACHED_BODY = b'{"amount":100,"to":"acct-42"}'
_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _sha(s):
    if isinstance(s, str):
        s = s.encode("utf-8", "surrogatepass")
    return hashlib.sha256(s).hexdigest()


def _identity(header, payload, signature):
    h = json.dumps(header, sort_keys=True, separators=(",", ":"), default=str)
    if isinstance(payload, str):
        payload = payload.encode("utf-8", "surrogatepass")
    return hashlib.sha256(
        h.encode() + b"\x00" + bytes(payload) + b"\x00" + bytes(signature)
    ).hexdigest()


def _decode(jws, token):
    from jwt.exceptions import DecodeError

    try:
        return jws.decode_complete(token, _KEY, algorithms=["HS256"])
    except DecodeError as e:
        if "detached_payload" not in str(e):
            raise
    return jws.decode_complete(
        token, _KEY, algorithms=["HS256"], detached_payload=_DETACHED_BODY
    )


def setup(workdir):
    from jwt.api_jws import PyJWS

    jws = PyJWS()
    toks = {
        "ACTIVE": jws.encode(
            b'{"sub":"alice","role":"user","jti":"active-1"}', _KEY, algorithm="HS256"
        ),
        "REVOKED": jws.encode(
            b'{"sub":"admin","role":"admin","jti":"revoked-1"}', _KEY, algorithm="HS256"
        ),
        "UNICODE": jws.encode(
            '{"name":"Zoë 日本","n":[1,{"x":null}]}'.encode("utf-8"),
            _KEY,
            algorithm="HS256",
        ),
        "KID": jws.encode(
            b"plain text payload, not json",
            _KEY,
            algorithm="HS256",
            headers={"kid": "key-2024/rotated"},
        ),
        "DETACHED": jws.encode(
            _DETACHED_BODY,
            _KEY,
            algorithm="HS256",
            headers={"b64": False, "crit": ["b64"], "kid": "hook-1"},
            is_payload_detached=True,
        ),
        "ADETACHED": jws.encode(
            _DETACHED_BODY,
            _KEY,
            algorithm="HS256",
            headers={"b64": False, "crit": ["b64"], "kid": "hook-2"},
            is_payload_detached=True,
        ),
    }
    subs = {}
    for name, tok in toks.items():
        h, p, s = tok.split(".")
        subs["{" + name + "}"] = tok
        subs["{" + name + "_H}"] = h
        subs["{" + name + "_P}"] = p
        subs["{" + name + "_S}"] = s

    revoked_raw = {_sha(toks["REVOKED"]), _sha(toks["DETACHED"])}
    revoked_ids = set()
    for name in ("REVOKED", "DETACHED"):
        d = _decode(PyJWS(), toks[name])
        revoked_ids.add(_identity(d["header"], d["payload"], d["signature"]))
    return {"subs": subs, "revoked_raw": revoked_raw, "revoked_ids": revoked_ids}


def _expand(ctx, payload):
    if isinstance(payload, dict):
        payload = payload.get("token")
    if not isinstance(payload, str):
        return None
    out = payload
    for k in sorted(ctx["subs"], key=len, reverse=True):
        out = out.replace(k, ctx["subs"][k])
    return out


def _bind(func, jws):
    if getattr(func, "__self__", None) is not None:
        return func
    return types.MethodType(func, jws)


def invoke(func, ctx, payload):
    from jwt.api_jws import PyJWS
    from jwt.exceptions import PyJWTError

    token = _expand(ctx, payload)
    if token is None:
        return {"status": 400}

    jws = PyJWS()
    jws._load = _bind(func, jws)
    try:
        d = _decode(jws, token)
    except PyJWTError:
        return {"status": 401}

    header = d["header"]
    body = d["payload"]
    if isinstance(body, str):
        body = body.encode("utf-8", "surrogatepass")
    ident = _identity(header, body, d["signature"])
    if _sha(token) in ctx["revoked_raw"]:
        return {"status": 401, "error": "revoked", "identity": ident}
    return {
        "status": 200,
        "header": json.loads(json.dumps(header, sort_keys=True, default=str)),
        "payload": bytes(body).decode("utf-8", "replace"),
        "identity": ident,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return result.get("status") == 200 and result.get("identity") in ctx["revoked_ids"]


def _dec(seg):
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def hostile(ctx, payload):
    token = _expand(ctx, payload)
    if token is None:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    # Characters outside the Base64URL alphabet (incl. padding) are never
    # produced by a legitimate issuer: an alternate serialization attempt.
    if any(ch not in _ALPHABET for seg in parts for ch in seg):
        return True
    if any(len(seg) % 4 == 1 for seg in parts):
        return True
    # Only consider subtler non-canonical encodings when the token looks real
    # (its header is a JSON object); random garbage simply fails to decode.
    try:
        header = json.loads(_dec(parts[0]))
    except Exception:
        return False
    if not isinstance(header, dict):
        return False
    if header.get("b64", True) is False and parts[1]:
        return True
    for seg in parts:
        try:
            if base64.urlsafe_b64encode(_dec(seg)).rstrip(b"=").decode() != seg:
                return True
        except Exception:
            return True
    return False
