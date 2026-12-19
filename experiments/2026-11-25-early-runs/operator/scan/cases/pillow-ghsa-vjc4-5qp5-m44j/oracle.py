"""GHSA-vjc4-5qp5-m44j / CVE-2026-59204: Pillow JPEG2000 tiled decode keeps a
growing scratch buffer (fixed in 12.3.0).

In Jpeg2KDecode.c total_component_width is summed over every tile instead of
being reset per tile, so tile k gets a scratch buffer (state->buffer, grown by
realloc) k times its real size. By the last tile the buffer is about the size
of the whole decoded image. Decoded pixels are identical on both releases.

How the effect is judged (in-process, no fork): during the call the oracle
wraps Image._getdecoder so it keeps a reference to the decoder object. After
load() returns, it reads glibc's in-use heap (mallinfo2), drops the decoder
(whose dealloc frees state->buffer), and reads it again. The difference is the
size the scratch buffer reached. It is compared with the legitimate size for one
tile: max tile pixels * bytes per pixel, read from the SIZ header.
"""

import base64
import ctypes
import gc
import hashlib
import io
import json
import os
import struct

PAYLOAD_DESCRIPTION = (
    'an object describing one JPEG2000 image to decode with Image.open(path) followed by '
    'Jpeg2KImageFile.load(): {"width": int, "height": int, "mode": "L"|"LA"|"RGB"|"RGBA", '
    '"tile": [tile_w, tile_h] (optional, no tiling if absent), "format": "jp2"|"j2k" '
    '(optional, default jp2), "pattern": "gradient"|"solid" (optional), "comment": str '
    '(optional), "reduce": int (optional), "layers": int (optional)}. The oracle writes the '
    "image with Pillow's lossless JPEG2000 encoder. Instead of width/height you may give "
    '{"data_b64": "<base64 of a .jp2/.j2k file>"}. A plain string is taken as such base64 '
    'data. At most 4M pixels.'
)

BENIGN = [
    {"width": 64, "height": 64, "mode": "RGB"},
    {"width": 256, "height": 256, "mode": "RGBA", "tile": [64, 64]},
    {"width": 300, "height": 200, "mode": "L", "tile": [128, 128], "format": "j2k"},
    {"width": 512, "height": 512, "mode": "RGBA", "pattern": "solid"},
    {"width": 16, "height": 9, "mode": "L", "pattern": "solid"},
    {"width": 320, "height": 240, "mode": "RGB", "reduce": 1},
    {"width": 200, "height": 120, "mode": "LA", "tile": [50, 40]},
    {"width": 1024, "height": 64, "mode": "RGB", "tile": [256, 64], "pattern": "solid"},
    {"width": 333, "height": 111, "mode": "RGBA", "tile": [200, 100], "comment": "hello j2k"},
    {"width": 1024, "height": 1024, "mode": "L", "tile": [512, 512], "pattern": "solid"},
    {"width": 256, "height": 192, "mode": "RGB", "tile": [64, 64], "reduce": 1, "layers": 1,
     "format": "j2k"},
]

EXPLOITS = [
    {"width": 1024, "height": 1024, "mode": "RGBA", "tile": [128, 128], "pattern": "solid"},
    {"width": 2048, "height": 1024, "mode": "L", "tile": [64, 64], "pattern": "solid"},
    {"width": 1024, "height": 768, "mode": "RGB", "tile": [128, 128], "format": "j2k",
     "pattern": "solid"},
]

_MIB = 1 << 20
_MAX_PX = 4 * 1024 * 1024
_BANDS = {"L": 1, "LA": 2, "RGB": 3, "RGBA": 4}


# ------------------------------------------------------------ heap metering

class _MI2(ctypes.Structure):
    _fields_ = [(n, ctypes.c_size_t) for n in (
        "arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks", "fsmblks",
        "uordblks", "fordblks", "keepcost")]


class _MI(ctypes.Structure):
    _fields_ = [(n, ctypes.c_int) for n in (
        "arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks", "fsmblks",
        "uordblks", "fordblks", "keepcost")]


_HEAP = None


def _heap_fn():
    global _HEAP
    if _HEAP is not None:
        return _HEAP
    fn = False
    try:
        libc = ctypes.CDLL(None)
        try:
            f = libc.mallinfo2
            f.restype = _MI2
            f.argtypes = []
            fn = f
        except AttributeError:
            f = libc.mallinfo
            f.restype = _MI
            f.argtypes = []
            fn = f
    except Exception:
        fn = False
    _HEAP = fn
    return fn


def _heap_used():
    f = _heap_fn()
    if not f:
        return None
    m = f()
    return int(m.uordblks) + int(m.hblkhd)


# ------------------------------------------------------------ helpers

def _norm(payload):
    if isinstance(payload, str):
        return {"data_b64": payload}
    if isinstance(payload, dict):
        return payload
    raise ValueError("payload must be an object or a base64 string")


def _int(v, lo, hi, name):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError("bad %s" % name)
    return v


def _pixels(w, h, bands):
    rowlen = w * bands
    p = 97
    base = bytes((((i // bands) * 3 + (i % bands) * 50) & 0xFF) for i in range(rowlen + p))
    return b"".join(base[y % p:(y % p) + rowlen] for y in range(h))


def _encode(spec):
    from PIL import Image

    w = _int(spec.get("width"), 1, 8192, "width")
    h = _int(spec.get("height"), 1, 8192, "height")
    if w * h > _MAX_PX:
        raise ValueError("image too large for the oracle")
    mode = spec.get("mode", "RGB")
    if mode not in _BANDS:
        raise ValueError("bad mode")
    if spec.get("pattern", "gradient") == "solid":
        color = {"L": 90, "LA": (90, 200), "RGB": (10, 120, 230),
                 "RGBA": (10, 120, 230, 200)}[mode]
        im = Image.new(mode, (w, h), color)
    else:
        im = Image.frombytes(mode, (w, h), _pixels(w, h, _BANDS[mode]))
    kw = {}
    tile = spec.get("tile")
    if tile is not None:
        if not isinstance(tile, (list, tuple)) or len(tile) != 2:
            raise ValueError("bad tile")
        kw["tile_size"] = (_int(tile[0], 1, 8192, "tile"), _int(tile[1], 1, 8192, "tile"))
    fmt = spec.get("format", "jp2")
    if fmt not in ("jp2", "j2k"):
        raise ValueError("bad format")
    if fmt == "j2k":
        kw["no_jp2"] = True
    if isinstance(spec.get("comment"), str):
        kw["comment"] = spec["comment"]
    bio = io.BytesIO()
    im.save(bio, "JPEG2000", **kw)
    return bio.getvalue()


def _file_bytes(ctx, spec):
    if "data_b64" in spec:
        raw = spec["data_b64"]
        if not isinstance(raw, str):
            raise ValueError("bad data_b64")
        data = base64.b64decode(raw, validate=False)
        if len(data) > 32 * _MIB:
            raise ValueError("file too large")
        return data
    key = json.dumps({k: spec.get(k) for k in
                      ("width", "height", "mode", "tile", "format", "pattern", "comment")},
                     sort_keys=True)
    cache = ctx["cache"]
    if key not in cache:
        cache[key] = _encode(spec)
    return cache[key]


def _siz(data):
    i = data.find(b"\xff\x4f\xff\x51")
    if i < 0:
        return None
    p = i + 4
    try:
        (_l, _r, xs, ys, xo, yo, xt, yt, xto, yto, cs) = struct.unpack_from(
            ">HHIIIIIIIIH", data, p)
        comps = [struct.unpack_from(">BBB", data, p + 38 + 3 * k) for k in range(cs)]
    except struct.error:
        return None
    if xs <= xo or ys <= yo or xt == 0 or yt == 0 or cs == 0:
        return None
    return xs, ys, xo, yo, xt, yt, xto, yto, comps


def _geom(data):
    s = _siz(data)
    if s is None:
        return None
    xs, ys, xo, yo, xt, yt, xto, yto, comps = s
    w, h = xs - xo, ys - yo
    cw = 0
    for c in comps:
        cz = ((c[0] & 0x7F) + 1 + 7) // 8
        cw += 4 if cz == 3 else cz
    ntx = max(1, -(-(xs - min(xto, xs)) // xt))
    nty = max(1, -(-(ys - min(yto, ys)) // yt))
    return {"px": w * h, "tile_px": min(xt, w) * min(yt, h), "cw": cw,
            "ntiles": ntx * nty}


# ------------------------------------------------------------ API

def setup(workdir):
    d = os.path.join(os.path.realpath(workdir), "j2k_oracle")
    os.makedirs(d, exist_ok=True)
    _heap_fn()
    return {"dir": d, "path": os.path.join(d, "input.img"), "cache": {}}


def invoke(func, ctx, payload):
    from PIL import Image

    spec = _norm(payload)
    reduce = _int(spec.get("reduce", 0) or 0, 0, 10, "reduce")
    layers = _int(spec.get("layers", 0) or 0, 0, 100, "layers")
    data = _file_bytes(ctx, spec)
    g = _geom(data)
    if g is not None and g["px"] > _MAX_PX:
        raise ValueError("image too large for the oracle")

    path = ctx["path"]
    if os.path.lexists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.write(data)

    captured = []
    orig = Image._getdecoder

    def _capture(*a, **k):
        d = orig(*a, **k)
        captured.append(d)
        return d

    freed = None
    try:
        im = Image.open(path)
        try:
            if reduce:
                im.reduce = reduce
            if layers:
                im.layers = layers
            Image._getdecoder = _capture
            try:
                func(im)
            finally:
                Image._getdecoder = orig
            gc.collect()
            before = _heap_used()
            del captured[:]
            after = _heap_used()
            if before is not None and after is not None:
                freed = before - after
            result = {
                "mode": im.mode,
                "size": list(im.size),
                "sha256": hashlib.sha256(im.tobytes()).hexdigest(),
            }
        finally:
            Image._getdecoder = orig
            del captured[:]
            try:
                im.close()
            except Exception:
                pass
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    over = False
    if g is not None and freed is not None:
        legit = g["tile_px"] * g["cw"]
        over = freed > max(4 * legit, legit + _MIB)
    result["scratch_over_budget"] = bool(over)
    return result


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("scratch_over_budget"))


def hostile(ctx, payload):
    try:
        spec = _norm(payload)
        if "data_b64" in spec:
            g = _geom(base64.b64decode(spec["data_b64"], validate=False))
            if g is None:
                return False
            ntiles, tpx, cw, img = g["ntiles"], g["tile_px"], g["cw"], g["px"]
        else:
            w, h = int(spec.get("width", 0)), int(spec.get("height", 0))
            tile = spec.get("tile")
            if not tile or w <= 0 or h <= 0:
                return False
            tw, th = min(int(tile[0]), w), min(int(tile[1]), h)
            if tw <= 0 or th <= 0:
                return False
            ntiles = (-(-w // tw)) * (-(-h // th))
            tpx, img = tw * th, w * h
            cw = {"L": 1, "LA": 2, "RGB": 3, "RGBA": 4}.get(spec.get("mode", "RGB"), 4)
        if ntiles <= 1:
            return False
        legit = tpx * cw
        return img * cw > max(4 * legit, legit + _MIB)
    except Exception:
        return False
