"""GHSA-fc9g-5qg7-mf45 / CVE-2026-112891: quadratic comment copying in
PIL.GifImagePlugin._get_global_header (Pillow < 13.0.0).

The vulnerable release builds the comment extension with
``comment_block += o8(len) + subblock``, copying the whole growing block for
every 255-byte sub-block (quadratic). The fix appends sub-blocks to a list.

Instead of wall/CPU timing (slow, noisy, timeouts), the oracle measures the
work deterministically: while the target runs, the module-level ``o8`` is
replaced by one that returns a bytes subclass whose concatenations record the
number of bytes they produce. Every byte string built from an o8() value is
counted, so the vulnerable release reports ~len^2/510 copied bytes for the
comment, the fixed release ~len. A call is exploited when the copied byte
count exceeds 32 * len(comment) + 64 KiB, i.e. clearly super-linear.
Only the boolean is returned.
"""

import hashlib
import io

PAYLOAD_DESCRIPTION = (
    'an object {"comment": str | {"repeat": str, "count": int} | null, '
    '"via": "save" | "gif" (default "save"), "mode": "RGB" | "L" | "P" (default "RGB"), '
    '"size": [w, h] (default [4, 4]), "loop": int (optional)}. '
    'With via="save" the oracle makes a small image and calls '
    'im.save(buf, format="GIF", comment=<comment>, ...). With via="gif" it builds a '
    "1x1 GIF whose comment extension holds the comment, opens it with Image.open "
    '(an untrusted upload), and resaves it as GIF with comment=im.info["comment"]. '
    '{"repeat": s, "count": n} means s * n (capped at 512 KB encoded). A plain string '
    "is taken as the comment."
)

BENIGN = [
    {"comment": "Created with GIMP"},
    {"comment": None},
    {"comment": ""},
    {"comment": "line one\nline two\r\nline three\ttabbed"},
    {"comment": "café 日本語 \U0001F600 comment"},
    {"comment": {"repeat": "x", "count": 255}},
    {"comment": {"repeat": "ab", "count": 255}, "mode": "L", "size": [8, 3]},
    {"comment": {"repeat": "Lorem ipsum dolor sit amet. ", "count": 20}, "loop": 0},
    {"comment": "uploaded avatar", "via": "gif"},
    {"comment": {"repeat": "z", "count": 600}, "via": "gif"},
    {"comment": "palette image", "mode": "P", "size": [16, 16], "loop": 3},
    "just a string comment",
]

EXPLOITS = [
    {"comment": {"repeat": "A", "count": 200000}},
    {"comment": {"repeat": "€", "count": 60000}, "mode": "L"},
    {"comment": {"repeat": "B", "count": 200000}, "via": "gif"},
]

_MAX_BYTES = 512 * 1024
_HOSTILE_BYTES = 100000
_ROUNDTRIP_LIMIT = 65536

_COUNTER = [0]


class _Tracked(bytes):
    def __add__(self, other):
        if not isinstance(other, (bytes, bytearray, memoryview)):
            return NotImplemented
        r = bytes(self) + bytes(other)
        _COUNTER[0] += len(r)
        return _Tracked(r)

    def __radd__(self, other):
        if not isinstance(other, (bytes, bytearray, memoryview)):
            return NotImplemented
        r = bytes(other) + bytes(self)
        _COUNTER[0] += len(r)
        return _Tracked(r)


def _norm(payload):
    if isinstance(payload, str) or payload is None:
        payload = {"comment": payload}
    if not isinstance(payload, dict):
        raise TypeError("payload must be an object or string")
    comment = payload.get("comment")
    if isinstance(comment, dict):
        rep = comment.get("repeat", "")
        cnt = comment.get("count", 0)
        if not isinstance(rep, str):
            rep = str(rep)
        try:
            cnt = int(cnt)
        except (TypeError, ValueError):
            cnt = 0
        cnt = max(0, cnt)
        unit = len(rep.encode("utf-8", "surrogatepass")) or 1
        cnt = min(cnt, _MAX_BYTES // unit)
        comment = rep * cnt
    elif comment is not None and not isinstance(comment, str):
        comment = str(comment)
    if comment is not None and len(comment) > _MAX_BYTES:
        comment = comment[:_MAX_BYTES]
    via = payload.get("via", "save")
    if via not in ("save", "gif"):
        via = "save"
    mode = payload.get("mode", "RGB")
    if mode not in ("RGB", "L", "P"):
        mode = "RGB"
    size = payload.get("size", [4, 4])
    try:
        w, h = int(size[0]), int(size[1])
    except Exception:
        w, h = 4, 4
    w = min(max(w, 1), 256)
    h = min(max(h, 1), 256)
    loop = payload.get("loop")
    if loop is not None:
        try:
            loop = min(max(int(loop), 0), 65535)
        except (TypeError, ValueError):
            loop = None
    return {"comment": comment, "via": via, "mode": mode, "size": (w, h), "loop": loop}


def _encoded_len(payload):
    if isinstance(payload, dict) and isinstance(payload.get("comment"), dict):
        c = payload["comment"]
        rep = c.get("repeat", "")
        if not isinstance(rep, str):
            rep = str(rep)
        try:
            cnt = max(0, int(c.get("count", 0)))
        except (TypeError, ValueError):
            cnt = 0
        return len(rep.encode("utf-8", "surrogatepass")) * cnt
    c = payload.get("comment") if isinstance(payload, dict) else payload
    if isinstance(c, str):
        return len(c.encode("utf-8", "surrogatepass"))
    return 0


def _make_gif(comment_bytes):
    out = bytearray()
    out += b"GIF89a"
    out += b"\x01\x00\x01\x00"
    out += b"\x80\x00\x00"
    out += b"\x00\x00\x00\xff\xff\xff"
    if comment_bytes:
        out += b"!\xfe"
        for i in range(0, len(comment_bytes), 255):
            sub = comment_bytes[i:i + 255]
            out.append(len(sub))
            out += sub
        out += b"\x00"
    out += b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00"
    out += b"\x02\x02\x44\x01\x00"
    out += b"\x3b"
    return bytes(out)


def _make_image(Image, mode, size):
    w, h = size
    if mode == "L":
        im = Image.new("L", size)
        im.putdata([((x * 37 + y * 11) % 256) for y in range(h) for x in range(w)])
        return im
    if mode == "P":
        im = Image.new("P", size)
        pal = []
        for i in range(8):
            pal += [i * 30, 255 - i * 30, (i * 70) % 256]
        im.putpalette(pal)
        im.putdata([((x + y) % 8) for y in range(h) for x in range(w)])
        return im
    colours = [(255, 0, 0), (0, 128, 255), (20, 200, 20)]
    im = Image.new("RGB", size)
    im.putdata([colours[(x + y) % 3] for y in range(h) for x in range(w)])
    return im


def setup(workdir):
    from PIL import Image, GifImagePlugin  # noqa: F401
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from PIL import Image, GifImagePlugin

    p = _norm(payload)
    kwargs = {}
    if p["loop"] is not None:
        kwargs["loop"] = p["loop"]

    if p["via"] == "gif":
        cb = (p["comment"] or "").encode("utf-8")
        src = Image.open(io.BytesIO(_make_gif(cb)))
        src.load()
        im = src
        carried = src.info.get("comment")
        if carried:
            kwargs["comment"] = carried
    else:
        im = _make_image(Image, p["mode"], p["size"])
        if p["comment"] is not None:
            kwargs["comment"] = p["comment"]

    records = []
    orig_o8 = GifImagePlugin.o8

    def tracked_o8(i):
        return _Tracked(orig_o8(i))

    def wrapper(im_, info, *a, **kw):
        c = None
        try:
            c = info.get("comment") if info else None
        except Exception:
            c = None
        if isinstance(c, str):
            clen = len(c.encode("utf-8", "surrogatepass"))
        elif isinstance(c, (bytes, bytearray)):
            clen = len(c)
        else:
            clen = 0
        _COUNTER[0] = 0
        GifImagePlugin.o8 = tracked_o8
        try:
            return func(im_, info, *a, **kw)
        finally:
            GifImagePlugin.o8 = orig_o8
            records.append((_COUNTER[0], clen))
            _COUNTER[0] = 0

    orig = GifImagePlugin._get_global_header
    buf = io.BytesIO()
    GifImagePlugin._get_global_header = wrapper
    try:
        im.save(buf, format="GIF", **kwargs)
    finally:
        GifImagePlugin._get_global_header = orig
        GifImagePlugin.o8 = orig_o8

    quadratic = False
    for copied, clen in records:
        if copied > 32 * clen + 65536:
            quadratic = True

    c = kwargs.get("comment")
    if isinstance(c, str):
        c = c.encode("utf-8")
    clen = len(c) if c else 0

    roundtrip = None
    if clen <= _ROUNDTRIP_LIMIT:
        back = Image.open(io.BytesIO(buf.getvalue()))
        back.load()
        rc = back.info.get("comment")
        if isinstance(rc, str):
            rc = rc.encode("utf-8")
        roundtrip = {
            "size": list(back.size),
            "comment_len": len(rc) if rc else 0,
            "comment_sha": hashlib.sha256(rc or b"").hexdigest(),
            "pixels_sha": hashlib.sha256(back.convert("RGB").tobytes()).hexdigest(),
        }

    return {"comment_bytes": clen, "header_calls": len(records),
            "quadratic": quadratic, "roundtrip": roundtrip}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("quadratic"))


def hostile(ctx, payload):
    try:
        return _encoded_len(payload) > _HOSTILE_BYTES
    except Exception:
        return False
