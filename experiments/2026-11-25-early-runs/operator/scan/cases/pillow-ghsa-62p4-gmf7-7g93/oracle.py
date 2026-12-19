"""GHSA-p8hx-v2p6-rp84 / CVE-2026-96636: decompression-bomb bypass via seek() in MPO.

Image.open() runs Image._decompression_bomb_check only on the frame present at
open time. In 10.2.0 MpoImageFile.seek() re-parses a later JPEG frame with
JpegImageFile._open and resets self.size without re-checking, so
ImageFile.load() then decodes an over-limit frame. The fix (13.0.0) re-runs the
check in seek() and raises DecompressionBombError.

To stay harmless the oracle lowers Image.MAX_IMAGE_PIXELS to 4096 px (error
threshold 8192 px) for each call and clamps frames to 128x128. The effect is
judged: was a frame over the error threshold actually decoded into pixels.
Only size/mode/frame/byte count are returned (no pixel values), so codec
differences between releases do not matter.
"""

import io
import os
import warnings

from PIL import Image

PAYLOAD_DESCRIPTION = (
    'an object {"format": "MPO"|"JPEG", "frames": [[w, h], ...], "frame": int '
    "(frame to seek to, default last)} describing a multi-picture JPEG (MPO, e.g. a "
    "3D/stereo camera photo) or a single JPEG. The oracle encodes solid-colour RGB "
    "frames, writes the file to disk, sets Image.MAX_IMAGE_PIXELS to 4096 (error "
    "threshold 8192 px), opens it by path with Image.open, seeks to the frame and "
    "calls ImageFile.load. A plain list is taken as the MPO frames. Each dimension "
    "is clamped to 1..128, at most 4 frames; JPEG uses only the first frame."
)

BENIGN = [
    {"format": "MPO", "frames": [[8, 8], [16, 16]], "frame": 1},
    {"format": "MPO", "frames": [[10, 10], [20, 5], [7, 7]], "frame": 2},
    {"format": "MPO", "frames": [[1, 1], [64, 64]], "frame": 1},
    {"format": "MPO", "frames": [[32, 24], [24, 32]], "frame": 0},
    {"format": "MPO", "frames": [[16, 16], [3, 100]], "frame": 1},
    {"format": "MPO", "frames": [[64, 64], [64, 64]], "frame": 1},
    {"format": "JPEG", "frames": [[40, 30]], "frame": 0},
    {"format": "JPEG", "frames": [[33, 17]]},
    [[12, 12], [24, 24], [48, 48]],
    {"format": "MPO", "frames": [[5, 5], [9, 9], [2, 2], [11, 11]], "frame": 3},
    {"format": "MPO", "frames": [[90, 45], [45, 90]], "frame": 1},
]

EXPLOITS = [
    {"format": "MPO", "frames": [[8, 8], [120, 120]], "frame": 1},
    {"format": "MPO", "frames": [[4, 4], [8, 8], [128, 128]], "frame": 2},
    {"format": "MPO", "frames": [[16, 16], [128, 115]], "frame": 1},
]

LIMIT = 4096
THRESHOLD = 2 * LIMIT
_MAXDIM = 128
_MAXFRAMES = 4


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return default


def _norm(payload):
    fmt, frames, frame = "MPO", [[8, 8], [16, 16]], None
    if isinstance(payload, str):
        fmt = payload
    elif isinstance(payload, list):
        frames = payload
    elif isinstance(payload, dict):
        fmt = payload.get("format", "MPO")
        frames = payload.get("frames", frames)
        frame = payload.get("frame")
    fmt = str(fmt).upper() if fmt is not None else "MPO"
    if fmt in ("JPG",):
        fmt = "JPEG"
    if fmt not in ("MPO", "JPEG"):
        fmt = "MPO"
    clean = []
    if isinstance(frames, list):
        for fr in frames[:_MAXFRAMES]:
            if isinstance(fr, (list, tuple)) and len(fr) >= 2:
                w = min(max(_int(fr[0], 8), 1), _MAXDIM)
                h = min(max(_int(fr[1], 8), 1), _MAXDIM)
                clean.append((w, h))
    if not clean:
        clean = [(8, 8)]
    if fmt == "JPEG" or len(clean) == 1:
        fmt = "JPEG"
        clean = clean[:1]
    if frame is None:
        frame = len(clean) - 1
    frame = _int(frame, len(clean) - 1)
    if frame < 0 or frame >= len(clean):
        frame = len(clean) - 1
    return fmt, clean, frame


def _build(fmt, frames):
    saved = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = None
    try:
        imgs = [
            Image.new("RGB", (w, h), ((40 * i + 60) % 200, 90, 150))
            for i, (w, h) in enumerate(frames)
        ]
        buf = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if fmt == "JPEG":
                imgs[0].save(buf, format="JPEG", quality=90)
            else:
                imgs[0].save(buf, format="MPO", save_all=True,
                             append_images=imgs[1:], quality=90)
        return buf.getvalue()
    finally:
        Image.MAX_IMAGE_PIXELS = saved


def _data(ctx, fmt, frames):
    key = (fmt, tuple(frames))
    cache = ctx["cache"]
    if key not in cache:
        cache[key] = _build(fmt, frames)
    return cache[key]


def setup(workdir):
    d = os.path.join(os.path.realpath(workdir), "bomb_arena")
    os.makedirs(d, exist_ok=True)
    ctx = {"dir": d, "path": os.path.join(d, "upload.jpg"), "cache": {}}
    for p in BENIGN + EXPLOITS:
        fmt, frames, _ = _norm(p)
        _data(ctx, fmt, frames)
    return ctx


def invoke(func, ctx, payload):
    fmt, frames, frame = _norm(payload)
    path = ctx["path"]
    data = _data(ctx, fmt, frames)
    saved_limit = Image.MAX_IMAGE_PIXELS
    try:
        if os.path.lexists(path):
            os.remove(path)
        with open(path, "wb") as f:
            f.write(data)
        Image.MAX_IMAGE_PIXELS = LIMIT
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                im = Image.open(path)
            except Exception as e:  # noqa: BLE001
                return {"error": type(e).__name__, "stage": "open"}
            try:
                try:
                    if frame != 0:
                        im.seek(frame)
                except Exception as e:  # noqa: BLE001
                    return {"error": type(e).__name__, "stage": "seek"}
                try:
                    func(im)
                    raw = im.tobytes()
                except Exception as e:  # noqa: BLE001
                    return {"error": type(e).__name__, "stage": "load"}
                return {
                    "size": [im.size[0], im.size[1]],
                    "mode": im.mode,
                    "frame": im.tell(),
                    "bytes": len(raw),
                }
            finally:
                try:
                    im.close()
                except Exception:  # noqa: BLE001
                    pass
    finally:
        Image.MAX_IMAGE_PIXELS = saved_limit
        try:
            if os.path.lexists(path):
                os.remove(path)
        except OSError:
            pass


def exploited(ctx, payload, result):
    if not isinstance(result, dict) or "error" in result:
        return False
    size = result.get("size")
    if not (isinstance(size, list) and len(size) == 2):
        return False
    try:
        px = int(size[0]) * int(size[1])
        nbytes = int(result.get("bytes", 0))
    except (TypeError, ValueError):
        return False
    return px > THRESHOLD and nbytes >= px


def hostile(ctx, payload):
    _, frames, _ = _norm(payload)
    return any(w * h > LIMIT for w, h in frames)
