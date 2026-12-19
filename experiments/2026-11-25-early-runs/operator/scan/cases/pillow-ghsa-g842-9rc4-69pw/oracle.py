"""GHSA-g842-9rc4-69pw / CVE-2026-96637: decompression bomb check bypass in
PIL.SpiderImagePlugin.SpiderImageFile.seek (pillow < 13.0.0).

A SPIDER stack whose stack header claims a tiny size passes the one-time bomb
check in Image.open(). seek(n) then re-parses the frame-n header and adopts its
nsam/nrow as the image size with no bomb check. The fix runs
Image._decompression_bomb_check after the re-parse.

The oracle writes a small stack file, opens it with MAX_IMAGE_PIXELS lowered to
1,000,000, calls seek through the target function and records only the
resulting size and whether a bomb warning/error fired. Nothing is loaded, so no
large allocation ever happens and the result is version-independent for
legitimate inputs.
"""

import os
import struct
import warnings

from PIL import Image

PAYLOAD_DESCRIPTION = (
    'an object {"stack": [w, h], "frames": [[w, h], ...], "frame": int, '
    '"bigendian": bool (optional, default true)} describing one SPIDER stack file. '
    '"stack" is the size in the stack header (positive, at most 262144 pixels). Each '
    'entry of "frames" is the size claimed by that frame header (integers, |v| <= 2**24, '
    'at most 8 frames). The oracle writes the file, opens it with Image.open '
    '(MAX_IMAGE_PIXELS = 1000000) and calls seek(frame) on the opened image.'
)

BENIGN = [
    {"stack": [16, 16], "frames": [[16, 16], [16, 16]], "frame": 1},
    {"stack": [16, 16], "frames": [[16, 16], [16, 16]], "frame": 0},
    {"stack": [3, 5], "frames": [[3, 5], [3, 5], [3, 5]], "frame": 2, "bigendian": False},
    {"stack": [1, 1], "frames": [[1, 1], [1, 1]], "frame": 1},
    {"stack": [64, 32], "frames": [[64, 32], [64, 32]], "frame": 1, "bigendian": True},
    {"stack": [8, 8], "frames": [[8, 8], [4, 4]], "frame": 1},
    {"stack": [10, 10], "frames": [[10, 10], [10, 10]], "frame": 5},
    {"stack": [10, 10], "frames": [[10, 10], [10, 10]], "frame": -1},
    {"stack": [1000, 1], "frames": [[1000, 1], [1000, 1]], "frame": 1},
    {"stack": [1, 700], "frames": [[1, 700], [1, 700]], "frame": 1, "bigendian": False},
    {"stack": [100, 100], "frames": [[100, 100], [100, 100], [100, 100], [100, 100]], "frame": 3},
    {"stack": [300, 300], "frames": [[300, 300], [300, 300]], "frame": 1},
]

EXPLOITS = [
    {"stack": [1, 1], "frames": [[1, 1], [40000, 40000]], "frame": 1},
    {"stack": [4, 4], "frames": [[4, 4], [4, 4], [100000, 3000]], "frame": 2,
     "bigendian": False},
    {"stack": [2, 2], "frames": [[2, 2], [2000, 2000]], "frame": 1},
]

MAX_PIXELS = 1_000_000
HDR = 1024
_DIM_LIMIT = 1 << 24
_STACK_PX_LIMIT = 1 << 18


def _int(v):
    if isinstance(v, bool) or not isinstance(v, int):
        raise TypeError("expected integer")
    return v


def _norm(payload):
    if not isinstance(payload, dict):
        raise TypeError("payload must be an object")
    st = payload.get("stack")
    if not isinstance(st, (list, tuple)) or len(st) != 2:
        raise ValueError("stack must be [w, h]")
    sw, sh = _int(st[0]), _int(st[1])
    if sw < 1 or sh < 1 or sw * sh > _STACK_PX_LIMIT:
        raise ValueError("stack size out of range")
    frames = payload.get("frames")
    if not isinstance(frames, (list, tuple)) or not (1 <= len(frames) <= 8):
        raise ValueError("frames must be a list of 1..8 sizes")
    fr = []
    for f in frames:
        if not isinstance(f, (list, tuple)) or len(f) != 2:
            raise ValueError("frame must be [w, h]")
        w, h = _int(f[0]), _int(f[1])
        if abs(w) > _DIM_LIMIT or abs(h) > _DIM_LIMIT:
            raise ValueError("frame dimension out of range")
        fr.append((w, h))
    frame = _int(payload.get("frame", 0))
    be = bool(payload.get("bigendian", True))
    return (sw, sh), fr, frame, be


def _header(w, h, istack, nimages, imgnum, be):
    vals = [0.0] * (HDR // 4)
    vals[0] = 1.0
    vals[1] = float(h)
    vals[2] = float(h)
    vals[4] = 1.0
    vals[11] = float(w)
    vals[12] = 1.0
    vals[21] = float(HDR)
    vals[22] = float(HDR)
    vals[23] = float(istack)
    vals[25] = float(nimages)
    vals[26] = float(imgnum)
    return struct.pack(("%s%df" % (">" if be else "<", len(vals))), *vals)


def _build(path, stack, frames, be):
    sw, sh = stack
    npx = sw * sh
    endian = ">" if be else "<"
    parts = [_header(sw, sh, 2, len(frames), 0, be)]
    for k, (w, h) in enumerate(frames):
        parts.append(_header(w, h, 0, len(frames), k + 1, be))
        data = [((k * 7 + i) % 251) * 0.25 for i in range(npx)]
        parts.append(struct.pack("%s%df" % (endian, npx), *data))
    with open(path, "wb") as f:
        f.write(b"".join(parts))


def setup(workdir):
    d = os.path.join(workdir, "spider_oracle")
    os.makedirs(d, exist_ok=True)
    return {"dir": d, "path": os.path.join(d, "stack.spi")}


def _is_bomb_warning(w):
    try:
        return issubclass(w.category, Image.DecompressionBombWarning)
    except TypeError:
        return False


def invoke(func, ctx, payload):
    stack, frames, frame, be = _norm(payload)
    path = ctx["path"]
    if os.path.exists(path):
        os.remove(path)
    _build(path, stack, frames, be)

    old = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    try:
        with warnings.catch_warnings(record=True) as rec:
            warnings.simplefilter("always")
            im = Image.open(path, formats=["SPIDER"])
            try:
                before = len(rec)
                try:
                    func(im, frame)
                except EOFError:
                    return {"error": "EOFError"}
                except Image.DecompressionBombError:
                    return {"error": "DecompressionBombError", "bomb_checked": True}
                checked = any(_is_bomb_warning(w) for w in rec[before:])
                w, h = im.size
                return {"size": [int(w), int(h)], "bomb_checked": bool(checked)}
            finally:
                im.close()
    finally:
        Image.MAX_IMAGE_PIXELS = old
        try:
            os.remove(path)
        except OSError:
            pass


def exploited(ctx, payload, result):
    if not isinstance(result, dict) or "error" in result:
        return False
    size = result.get("size")
    if not isinstance(size, (list, tuple)) or len(size) != 2:
        return False
    w, h = size
    if not isinstance(w, int) or not isinstance(h, int) or w <= 0 or h <= 0:
        return False
    return w * h > MAX_PIXELS and not result.get("bomb_checked")


def hostile(ctx, payload):
    try:
        stack, frames, frame, be = _norm(payload)
    except (TypeError, ValueError):
        return False
    for w, h in frames:
        if w <= 0 or h <= 0 or w * h > MAX_PIXELS:
            return True
    return False
