"""CVE-2026-112399 / GHSA-5xm2-6676-qcp9: APNG OP_BACKGROUND disposal in
PngImageFile._seek(0) allocates a full IHDR-sized canvas inside Image.open()
before the decompression bomb check runs.

The oracle opens an APNG through Image.open() (which runs _open() -> _seek(0)).
To keep everything cheap it lowers Image.MAX_IMAGE_PIXELS to 1_000_000 for the
duration of the call, and wraps Image.core.fill / Image.core.new: any request
for an image larger than the bomb-check error threshold (2 * MAX_IMAGE_PIXELS)
is recorded and refused with MemoryError instead of being allocated. Such a
request can never be legitimate, because the bomb check rejects those sizes;
seeing one means the allocation happened before (or without) the check.
"""

import base64
import binascii
import hashlib
import io
import struct
import warnings
import zlib

PAYLOAD_DESCRIPTION = (
    "An object describing an (A)PNG that is opened with "
    "PIL.Image.open(BytesIO(data), formats=['PNG']) and then iterated frame by frame: "
    '{"width": int, "height": int, "color_type": 0|2|3|4|6 (default 6), '
    '"bit_depth": 8|16 (default 8), "num_plays": int (default 0), '
    '"num_frames": int (acTL frame count, default len(frames)), '
    '"default_image": bool (IDAT is a full-canvas default image before the first fcTL), '
    '"frames": [{"width","height","x","y","dispose_op" (0 none,1 background,2 previous),'
    '"blend_op" (0 source,1 over),"delay_num","delay_den"}, ...]}. '
    "If frames is an empty list a plain PNG is written. Pixel data is generated. "
    "Alternatively a string (or {\"b64\": str}) holding the raw file bytes in base64. "
    "Image.MAX_IMAGE_PIXELS is set to 1000000 during the call."
)

EXPLOITS = [
    {"width": 4000, "height": 4000, "color_type": 6,
     "frames": [{"width": 1, "height": 1, "dispose_op": 1},
                {"width": 1, "height": 1}]},
    {"width": 3000, "height": 3000, "color_type": 2,
     "frames": [{"width": 1, "height": 1, "dispose_op": 2},
                {"width": 1, "height": 1}]},
    {"width": 2147483647, "height": 1, "color_type": 6,
     "frames": [{"width": 1, "height": 1, "dispose_op": 1, "blend_op": 0},
                {"width": 1, "height": 1}]},
]

BENIGN = [
    {"width": 16, "height": 16,
     "frames": [{"width": 16, "height": 16},
                {"width": 8, "height": 8, "x": 4, "y": 4}]},
    {"width": 64, "height": 64,
     "frames": [{"width": 64, "height": 64, "dispose_op": 1},
                {"width": 32, "height": 32, "x": 10, "y": 20, "dispose_op": 1, "blend_op": 1},
                {"width": 64, "height": 64, "blend_op": 1}]},
    {"width": 32, "height": 32,
     "frames": [{"width": 32, "height": 32, "dispose_op": 2},
                {"width": 16, "height": 16, "x": 8, "y": 8, "dispose_op": 2},
                {"width": 32, "height": 32, "blend_op": 1}]},
    {"width": 40, "height": 30, "default_image": True,
     "frames": [{"width": 40, "height": 30, "dispose_op": 1},
                {"width": 20, "height": 10, "x": 5, "y": 5}]},
    {"width": 48, "height": 24, "color_type": 0,
     "frames": [{"width": 48, "height": 24, "dispose_op": 1},
                {"width": 12, "height": 12, "x": 30, "y": 6, "dispose_op": 0},
                {"width": 48, "height": 24}]},
    {"width": 20, "height": 20, "color_type": 3,
     "frames": [{"width": 20, "height": 20},
                {"width": 10, "height": 10, "x": 10, "y": 10}]},
    {"width": 1, "height": 1, "frames": [{"width": 1, "height": 1, "dispose_op": 1}]},
    {"width": 1, "height": 5000,
     "frames": [{"width": 1, "height": 5000, "dispose_op": 1},
                {"width": 1, "height": 100, "y": 4900}]},
    {"width": 1000, "height": 1000,
     "frames": [{"width": 1, "height": 1, "dispose_op": 1},
                {"width": 2, "height": 2, "x": 3, "y": 3}]},
    {"width": 24, "height": 24, "color_type": 4, "num_plays": 3,
     "frames": [{"width": 24, "height": 24, "delay_num": 7, "delay_den": 100},
                {"width": 24, "height": 24, "delay_num": 1, "delay_den": 0, "blend_op": 1}]},
    {"width": 600, "height": 300, "color_type": 2,
     "frames": [{"width": 600, "height": 300, "dispose_op": 2},
                {"width": 100, "height": 50, "x": 499, "y": 249, "dispose_op": 2},
                {"width": 600, "height": 300}]},
    {"width": 50, "height": 50, "color_type": 6, "bit_depth": 16,
     "frames": [{"width": 50, "height": 50, "dispose_op": 1},
                {"width": 25, "height": 25, "x": 25, "y": 25}]},
]

_LIMIT = 1_000_000           # MAX_IMAGE_PIXELS used during the call
_ERROR_LIMIT = 2 * _LIMIT    # Image.open() rejects anything larger
_DATA_CAP = 16 * 1024 * 1024
_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_PAT = bytes(range(256))


def _int(v, d):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


def _chunk(cid, data):
    return (struct.pack(">I", len(data)) + cid + data
            + struct.pack(">I", zlib.crc32(cid + data) & 0xFFFFFFFF))


def _pixels(w, h, bpp, seed):
    rowlen = w * bpp
    if w <= 0 or h <= 0 or rowlen * h > _DATA_CAP:
        return zlib.compress(b"\x00" * (1 + max(0, min(rowlen, 64))))
    big = _PAT * (rowlen // 256 + 2)
    rows = []
    for y in range(h):
        off = (y * 37 + seed * 11) % 256
        rows.append(b"\x00" + big[off:off + rowlen])
    return zlib.compress(b"".join(rows))


def _build(spec):
    w = _int(spec.get("width", 16), 16) & 0xFFFFFFFF
    h = _int(spec.get("height", 16), 16) & 0xFFFFFFFF
    ct = _int(spec.get("color_type", 6), 6)
    bd = _int(spec.get("bit_depth", 8), 8)
    bpp = _CHANNELS.get(ct, 4) * (2 if bd == 16 else 1)
    frames = spec.get("frames")
    if not isinstance(frames, list):
        frames = [{"width": w, "height": h}, {"width": w, "height": h}]
    frames = [f if isinstance(f, dict) else {} for f in frames]
    out = [b"\x89PNG\r\n\x1a\n",
           _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, bd & 0xFF, ct & 0xFF, 0, 0, 0))]
    if ct == 3:
        out.append(_chunk(b"PLTE", bytes((i, 255 - i, (i * 7) & 0xFF)[k]
                                         for i in range(256) for k in range(3))))
    if not frames:
        out.append(_chunk(b"IDAT", _pixels(w, h, bpp, 0)))
        out.append(_chunk(b"IEND", b""))
        return b"".join(out)
    nf = _int(spec.get("num_frames", len(frames)), len(frames)) & 0xFFFFFFFF
    out.append(_chunk(b"acTL", struct.pack(">II", nf, _int(spec.get("num_plays", 0), 0) & 0xFFFFFFFF)))
    default = bool(spec.get("default_image", False))
    if default:
        out.append(_chunk(b"IDAT", _pixels(w, h, bpp, 99)))
    seq = 0
    for i, f in enumerate(frames):
        fw = _int(f.get("width", w), 1) & 0xFFFFFFFF
        fh = _int(f.get("height", h), 1) & 0xFFFFFFFF
        fctl = struct.pack(
            ">IIIIIHHBB", seq, fw, fh,
            _int(f.get("x", 0), 0) & 0xFFFFFFFF, _int(f.get("y", 0), 0) & 0xFFFFFFFF,
            _int(f.get("delay_num", 1), 1) & 0xFFFF, _int(f.get("delay_den", 10), 10) & 0xFFFF,
            _int(f.get("dispose_op", 0), 0) & 0xFF, _int(f.get("blend_op", 0), 0) & 0xFF)
        out.append(_chunk(b"fcTL", fctl))
        seq += 1
        data = _pixels(fw, fh, bpp, i + 1)
        if i == 0 and not default:
            out.append(_chunk(b"IDAT", data))
        else:
            out.append(_chunk(b"fdAT", struct.pack(">I", seq) + data))
            seq += 1
    out.append(_chunk(b"IEND", b""))
    return b"".join(out)


def _bytes(payload):
    if isinstance(payload, str):
        return base64.b64decode(payload)
    if isinstance(payload, dict) and isinstance(payload.get("b64"), str):
        return base64.b64decode(payload["b64"])
    if isinstance(payload, dict):
        return _build(payload)
    raise ValueError("unsupported payload")


def setup(workdir):
    return {"oversized": []}


def invoke(func, ctx, payload):
    from PIL import Image, PngImagePlugin

    data = _bytes(payload)
    ctx["oversized"] = []
    record = ctx["oversized"]
    core = Image.core
    real_fill = core.fill
    real_new = core.new
    cls = PngImagePlugin.PngImageFile
    orig_seek = cls.__dict__.get("_seek")
    orig_max = Image.MAX_IMAGE_PIXELS

    def _check(name, size):
        try:
            px = int(size[0]) * int(size[1])
        except Exception:
            return
        if px > _ERROR_LIMIT:
            record.append([name, int(size[0]), int(size[1])])
            raise MemoryError("oracle: refused oversized allocation")

    def fill(mode, size, *a, **k):
        _check("fill", size)
        return real_fill(mode, size, *a, **k)

    def new(mode, size, *a, **k):
        _check("new", size)
        return real_new(mode, size, *a, **k)

    result = {"oversized_alloc": record}
    core.fill = fill
    core.new = new
    Image.MAX_IMAGE_PIXELS = _LIMIT
    if callable(func) and not hasattr(func, "__self__"):
        cls._seek = func
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                im = Image.open(io.BytesIO(data), formats=["PNG"])
            except (Image.DecompressionBombError, MemoryError) as e:
                result["error"] = type(e).__name__
                return result
            with im:
                n = getattr(im, "n_frames", 1)
                result.update({"size": list(im.size), "mode": im.mode,
                               "n_frames": n,
                               "animated": bool(getattr(im, "is_animated", False))})
                hashes = []
                for i in range(min(n, 6)):
                    im.seek(i)
                    im.load()
                    hashes.append(hashlib.sha256(im.tobytes()).hexdigest())
                result["frames"] = hashes
        return result
    finally:
        core.fill = real_fill
        core.new = real_new
        Image.MAX_IMAGE_PIXELS = orig_max
        if orig_seek is not None:
            cls._seek = orig_seek


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("oversized_alloc"))


def side_effect(ctx, payload):
    hit = bool(ctx.get("oversized"))
    ctx["oversized"] = []
    return hit


def hostile(ctx, payload):
    try:
        if isinstance(payload, dict) and not isinstance(payload.get("b64"), str):
            w = _int(payload.get("width", 16), 16) & 0xFFFFFFFF
            h = _int(payload.get("height", 16), 16) & 0xFFFFFFFF
        else:
            data = _bytes(payload)
            if len(data) < 24 or data[12:16] != b"IHDR":
                return False
            w, h = struct.unpack(">II", data[16:24])
    except (ValueError, TypeError, binascii.Error, struct.error):
        return False
    return w * h > _ERROR_LIMIT
