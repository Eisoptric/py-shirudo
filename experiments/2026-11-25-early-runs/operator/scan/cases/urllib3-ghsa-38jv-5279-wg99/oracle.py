"""GHSA-38jv-5279-wg99 / CVE-2026-21441: urllib3 HTTPResponse.drain_conn decodes
redirect bodies (decompression bomb) even with preload_content=False.

Before the fix, drain_conn() calls self.read(), so a redirect body with
Content-Encoding gets fully decompressed with no limit. The fix calls
read(decode_content=self._has_decoded_content), so nothing is decoded unless the
caller already started decoding.

The oracle builds a real HTTPResponse (preload_content=False) over a BytesIO
body, puts a counting proxy around the response's own decoder, and calls
drain_conn. It judges the effect: how many bytes were decompressed while
draining. If that is more than 1 MiB and the caller never started decoding,
the safeguard was bypassed.
"""

import base64
import gzip
import io
import zlib

PAYLOAD_DESCRIPTION = (
    'an object describing one HTTP redirect response that the client drains: '
    '{"status": int (default 302), "encoding": "gzip"|"deflate"|"identity"|other '
    'Content-Encoding value (default "identity"), and one body source: "content": str '
    '(text that is compressed with the encoding), "inflate_size": int (that many zero '
    'bytes, compressed with the encoding, capped at 64 MiB), or "body_b64": str (raw '
    'wire bytes sent as they are), "pre_read": int (optional, default 0: how many '
    'decoded bytes the caller reads with read(amt) before draining)}. The oracle '
    'builds urllib3.response.HTTPResponse(BytesIO(body), headers, status, '
    'preload_content=False) and calls drain_conn on it.'
)

EXPLOITS = [
    {"status": 302, "encoding": "gzip", "inflate_size": 16777216},
    {"status": 301, "encoding": "deflate", "inflate_size": 16777216},
    {"status": 307, "encoding": "gzip", "inflate_size": 8388608},
]

BENIGN = [
    {"status": 302, "encoding": "identity", "content": "<html><a href='/next'>moved</a></html>"},
    {"status": 301, "content": ""},
    {"status": 303, "encoding": "gzip", "content": "foo"},
    {"status": 302, "encoding": "deflate", "content": "Redirecting to /login ..."},
    {"status": 308, "encoding": "GZIP", "content": "permanent redirect"},
    {"status": 302, "encoding": "gzip", "content": ""},
    {"status": 307, "encoding": "gzip", "inflate_size": 102400, "pre_read": 1},
    {"status": 302, "encoding": "gzip", "inflate_size": 2097152, "pre_read": 4},
    {"status": 200, "encoding": "identity", "content": "plain body, not a redirect"},
    {"status": 302, "encoding": "identity", "body_b64": "AAECAwT/"},
    {"status": 303, "encoding": "deflate", "content": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "pre_read": 10},
]

LIMIT = 1 << 20
MAX_INFLATE = 64 << 20


def _norm(payload):
    if not isinstance(payload, dict):
        payload = {"content": payload if isinstance(payload, str) else ""}
    try:
        status = int(payload.get("status", 302))
    except (TypeError, ValueError):
        status = 302
    enc = payload.get("encoding", "identity")
    if not isinstance(enc, str):
        enc = "identity"
    try:
        pre = max(0, min(int(payload.get("pre_read", 0) or 0), 1 << 20))
    except (TypeError, ValueError):
        pre = 0
    if "body_b64" in payload:
        try:
            raw = base64.b64decode(str(payload.get("body_b64") or ""))
        except Exception:
            raw = b""
        return status, enc, raw, pre
    if "inflate_size" in payload:
        try:
            n = max(0, min(int(payload.get("inflate_size") or 0), MAX_INFLATE))
        except (TypeError, ValueError):
            n = 0
        data = b"\x00" * n
    else:
        c = payload.get("content", "")
        data = (c if isinstance(c, str) else str(c)).encode("utf-8")
    e = enc.strip().lower()
    if e in ("gzip", "x-gzip"):
        raw = gzip.compress(data, mtime=0)
    elif e == "deflate":
        raw = zlib.compress(data)
    else:
        raw = data
    return status, enc, raw, pre


class _Counter:
    def __init__(self, inner, box):
        self._inner = inner
        self._box = box

    def decompress(self, *a, **k):
        out = self._inner.decompress(*a, **k)
        if self._box["on"]:
            self._box["n"] += len(out or b"")
        return out

    def flush(self, *a, **k):
        out = self._inner.flush(*a, **k)
        if self._box["on"]:
            self._box["n"] += len(out or b"")
        return out

    def __getattr__(self, name):
        return getattr(self._inner, name)


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from urllib3.response import HTTPResponse

    status, enc, raw, pre = _norm(payload)
    fp = io.BytesIO(raw)
    headers = {"Content-Length": str(len(raw)), "Location": "/next"}
    if enc:
        headers["Content-Encoding"] = enc
    resp = HTTPResponse(
        body=fp,
        headers=headers,
        status=status,
        preload_content=False,
        decode_content=True,
        request_method="GET",
        enforce_content_length=True,
    )
    box = {"n": 0, "on": False}
    try:
        resp._init_decoder()
        if getattr(resp, "_decoder", None) is not None:
            resp._decoder = _Counter(resp._decoder, box)
    except Exception:
        pass
    pre_len = 0
    if pre:
        try:
            pre_len = len(resp.read(pre))
        except Exception:
            pre_len = -1
    caller_decoding = bool(getattr(resp, "_has_decoded_content", False)) or pre > 0
    box["on"] = True
    try:
        func(resp)
    finally:
        box["on"] = False
    drained = fp.closed or fp.tell() >= len(raw)
    return {
        "status": status,
        "pre_read_len": pre_len,
        "drained": bool(drained),
        "caller_decoding": caller_decoding,
        "drain_decoded_over_limit": box["n"] > LIMIT,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("drain_decoded_over_limit")) and not result.get("caller_decoding")


def hostile(ctx, payload):
    try:
        status, enc, raw, pre = _norm(payload)
    except Exception:
        return False
    if pre:
        return False
    e = enc.strip().lower()
    if e in ("gzip", "x-gzip"):
        wbits_list = [16 + zlib.MAX_WBITS]
    elif e == "deflate":
        wbits_list = [zlib.MAX_WBITS, -zlib.MAX_WBITS]
    else:
        return False
    for wb in wbits_list:
        try:
            d = zlib.decompressobj(wb)
            out = d.decompress(raw, LIMIT + 1)
            return len(out) > LIMIT
        except zlib.error:
            continue
    return False
