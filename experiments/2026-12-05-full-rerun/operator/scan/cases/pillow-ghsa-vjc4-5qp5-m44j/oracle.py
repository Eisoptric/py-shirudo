"""GHSA-vjc4-5qp5-m44j: Pillow JPEG2000 tiled decode keeps a growing scratch buffer (DoS).

In Jpeg2KDecode.c (< 12.3.0) total_component_width is summed across all tiles
instead of being recomputed per tile. tile_bytes is derived from it, so
state->buffer is realloc'd up to roughly the size of the whole decoded image
even when every tile is small. A decode therefore needs about twice the image
memory instead of about one image's worth.

The oracle judges the effect: each load runs in a forked child under an
address-space cap of (current VM size + 1.25 * decoded image bytes + 8 MB).
A correct decoder (image + one tile buffer + small overhead) fits. The
vulnerable decoder of a many-tile image needs ~2x image bytes and fails with
an out-of-memory error after the image buffer was allocated.
"""

import base64
import hashlib
import json
import os
import select
import signal
import struct
import time

PAYLOAD_DESCRIPTION = (
    "An object describing a JPEG2000 image that the oracle encodes with Pillow and then "
    'decodes via Image.open(path) + Jpeg2KImageFile.load: {"size": [w, h], "mode": '
    '"L"|"LA"|"RGB"|"RGBA" (default RGBA), "tile": [tw, th] (optional tile size), '
    '"codec": "jp2"|"j2k" (default jp2), "pattern": "solid"|"gradient"|"noise" (default '
    'solid), "comment": str (optional), "reduce": int (optional), "layers": int (optional)}. '
    "Alternatively a list [w, h, tw, th] (RGBA, jp2), or a string with a base64 encoded raw "
    "JPEG2000 file (jp2 or j2k codestream). Sizes are clamped to at most 3072x3072, tiles "
    "to at least 16x16."
)

EXPLOITS = [
    {"size": [2560, 2560], "mode": "RGBA", "tile": [160, 160], "codec": "jp2"},
    {"size": [3072, 3072], "mode": "RGBA", "tile": [256, 256], "codec": "j2k"},
    {"size": [2560, 2560], "mode": "RGBA", "tile": [128, 128], "codec": "jp2"},
]

BENIGN = [
    {"size": [64, 64], "mode": "RGB"},
    {"size": [100, 50], "mode": "L"},
    {"size": [33, 17], "mode": "LA"},
    {"size": [256, 256], "mode": "RGBA", "tile": [64, 64]},
    {"size": [512, 384], "mode": "RGB", "tile": [128, 128], "codec": "j2k"},
    {"size": [1, 1], "mode": "L"},
    {"size": [300, 200], "mode": "RGB", "pattern": "gradient"},
    {"size": [640, 480], "mode": "RGBA", "tile": [640, 240]},
    {"size": [1000, 10], "mode": "L", "codec": "j2k"},
    {"size": [200, 120], "mode": "RGB", "comment": "scanned by unit 7"},
    {"size": [96, 96], "mode": "RGBA", "tile": [32, 32], "pattern": "noise"},
]

_MAX_SIDE = 3072
_MIN_TILE = 16
_MAX_RAW = 8 * 1024 * 1024
_TIMEOUT = 180.0
_SLACK = 8 * 1024 * 1024
_PIXEL_BYTES = {"1": 1, "L": 1, "P": 1, "I;16": 2, "I;16B": 2, "I;16L": 2}


def _clamp(v, lo, hi, default):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _norm(payload):
    """Return ("raw", bytes, opts) or ("spec", dict, opts)."""
    if isinstance(payload, str):
        try:
            data = base64.b64decode(payload, validate=False)
        except Exception:
            data = b""
        return "raw", data[:_MAX_RAW], {}
    if isinstance(payload, list):
        vals = list(payload) + [None] * 4
        spec = {"size": vals[0:2], "tile": vals[2:4] if vals[2] is not None else None}
        payload = spec
    if not isinstance(payload, dict):
        payload = {}
    size = payload.get("size") or [64, 64]
    if not isinstance(size, (list, tuple)) or len(size) < 2:
        size = [64, 64]
    w = _clamp(size[0], 1, _MAX_SIDE, 64)
    h = _clamp(size[1], 1, _MAX_SIDE, 64)
    mode = payload.get("mode", "RGBA")
    if mode not in ("L", "LA", "RGB", "RGBA"):
        mode = "RGBA"
    tile = payload.get("tile")
    if isinstance(tile, (list, tuple)) and len(tile) >= 2:
        tw = _clamp(tile[0], _MIN_TILE, max(_MIN_TILE, w), w)
        th = _clamp(tile[1], _MIN_TILE, max(_MIN_TILE, h), h)
        tile = [tw, th]
    else:
        tile = None
    codec = "j2k" if payload.get("codec") == "j2k" else "jp2"
    pattern = payload.get("pattern", "solid")
    if pattern not in ("solid", "gradient", "noise"):
        pattern = "solid"
    comment = payload.get("comment")
    if not isinstance(comment, str):
        comment = None
    else:
        comment = comment[:200]
    opts = {
        "reduce": _clamp(payload.get("reduce", 0), 0, 5, 0),
        "layers": _clamp(payload.get("layers", 0), 0, 50, 0),
    }
    spec = {"size": [w, h], "mode": mode, "tile": tile, "codec": codec,
            "pattern": pattern, "comment": comment}
    if spec["data_b64"] if False else False:
        pass
    return "spec", spec, opts


def _make_image(spec):
    from PIL import Image

    w, h = spec["size"]
    mode = spec["mode"]
    bands = len(mode)
    pattern = spec["pattern"]
    if pattern == "solid":
        colors = {"L": 128, "LA": (128, 200), "RGB": (30, 120, 220), "RGBA": (30, 120, 220, 255)}
        return Image.new(mode, (w, h), colors[mode])
    if pattern == "gradient":
        g = Image.linear_gradient("L").resize((w, h))
        r = g.rotate(90).resize((w, h))
        chans = [g, r, g.point(lambda v: 255 - v), Image.new("L", (w, h), 255)]
        if mode == "L":
            return g
        if mode == "LA":
            return Image.merge("LA", (g, chans[3]))
        if mode == "RGB":
            return Image.merge("RGB", chans[:3])
        return Image.merge("RGBA", chans)
    n = w * h * bands
    data = hashlib.shake_256(b"pyshirudo-j2k-noise").digest(n)
    return Image.frombytes(mode, (w, h), data)


def _file_for(ctx, kind, obj):
    key = hashlib.sha256(
        (kind + ":" + (obj.hex() if kind == "raw" else json.dumps(obj, sort_keys=True))).encode()
    ).hexdigest()[:32]
    cache = ctx["cache"]
    if key in cache and os.path.exists(cache[key]):
        return cache[key]
    if kind == "raw":
        path = os.path.join(ctx["dir"], key + ".bin")
        with open(path, "wb") as f:
            f.write(obj)
    else:
        ext = ".j2k" if obj["codec"] == "j2k" else ".jp2"
        path = os.path.join(ctx["dir"], key + ext)
        tmp = path + ".tmp" + ext
        im = _make_image(obj)
        kw = {}
        if obj["tile"]:
            kw["tile_size"] = tuple(obj["tile"])
        if obj["codec"] == "j2k":
            kw["no_jp2"] = True
        if obj["comment"]:
            kw["comment"] = obj["comment"]
        im.save(tmp, "JPEG2000", **kw)
        os.replace(tmp, path)
    cache[key] = path
    return path


def _vmsize():
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmSize:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


def _child(func, path, opts, wfd):
    out = {}
    try:
        import resource
        from PIL import Image

        im = Image.open(path)
        if opts.get("reduce"):
            try:
                im.reduce = opts["reduce"]
            except Exception:
                pass
        if opts.get("layers"):
            try:
                im.layers = opts["layers"]
            except Exception:
                pass
        w, h = im.size
        nbytes = w * h * _PIXEL_BYTES.get(im.mode, 4)
        base = _vmsize()
        old = resource.getrlimit(resource.RLIMIT_AS)
        capped = False
        if base is not None:
            cap = base + nbytes + nbytes // 4 + _SLACK
            hard = old[1]
            if hard != resource.RLIM_INFINITY:
                cap = min(cap, hard)
            try:
                resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
                capped = True
            except (ValueError, OSError):
                capped = False
        err = None
        try:
            func(im)
        except BaseException as e:  # noqa: BLE001
            err = e
        if capped:
            try:
                resource.setrlimit(resource.RLIMIT_AS, old)
            except (ValueError, OSError):
                pass
        d = vars(im)
        allocated = d.get("_im", d.get("im")) is not None
        if err is None:
            out = {"ok": True, "size": list(im.size), "mode": im.mode,
                   "sha256": hashlib.sha256(im.tobytes()).hexdigest()}
        else:
            msg = str(err)
            oom = isinstance(err, MemoryError) or (
                isinstance(err, OSError) and ("out of memory" in msg.lower() or "-9" in msg)
            )
            out = {"ok": False, "error": type(err).__name__,
                   "memory_exceeded": bool(oom and allocated and capped)}
    except BaseException as e:  # noqa: BLE001
        out = {"ok": False, "error": type(e).__name__, "memory_exceeded": False}
    try:
        data = json.dumps(out).encode()
        while data:
            n = os.write(wfd, data)
            data = data[n:]
    finally:
        os._exit(0)


def setup(workdir):
    d = os.path.join(os.path.realpath(workdir), "j2k_oracle_cache")
    os.makedirs(d, exist_ok=True)
    return {"dir": d, "cache": {}}


def invoke(func, ctx, payload):
    kind, obj, opts = _norm(payload)
    path = _file_for(ctx, kind, obj)
    if not hasattr(os, "fork"):
        from PIL import Image
        im = Image.open(path)
        func(im)
        return {"ok": True, "size": list(im.size), "mode": im.mode,
                "sha256": hashlib.sha256(im.tobytes()).hexdigest()}
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        _child(func, path, opts, w)
        os._exit(0)
    os.close(w)
    chunks = []
    deadline = time.monotonic() + _TIMEOUT
    timed_out = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([r], [], [], left)
            if not ready:
                continue
            b = os.read(r, 65536)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(r)
    if timed_out:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        _, status = os.waitpid(pid, 0)
    except ChildProcessError:
        status = 0
    if timed_out:
        return {"ok": False, "error": "timeout", "memory_exceeded": False}
    try:
        res = json.loads(b"".join(chunks).decode())
    except Exception:
        sig = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None
        return {"ok": False, "error": "child-died", "signal": sig, "memory_exceeded": False}
    if not res.get("ok") and not res.get("memory_exceeded"):
        raise RuntimeError("load failed: %s" % res.get("error"))
    return res


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("memory_exceeded"))


def _siz_from_raw(data):
    i = data.find(b"\xff\x4f\xff\x51")
    if i < 0 or len(data) < i + 4 + 38:
        return None
    try:
        (_, _, xsiz, ysiz, xo, yo, xt, yt, xto, yto) = struct.unpack_from(
            ">HHIIIIIIII", data, i + 4)
    except struct.error:
        return None
    w, h = max(0, xsiz - xo), max(0, ysiz - yo)
    if xt == 0 or yt == 0:
        return None
    nx = -(-(xsiz - xto) // xt) if xsiz > xto else 0
    ny = -(-(ysiz - yto) // yt) if ysiz > yto else 0
    return w, h, nx * ny


def hostile(ctx, payload):
    kind, obj, _ = _norm(payload)
    if kind == "raw":
        info = _siz_from_raw(obj)
        if info is None:
            return False
        w, h, ntiles = info
    else:
        w, h = obj["size"]
        if obj["tile"]:
            tw, th = obj["tile"]
            ntiles = (-(-w // tw)) * (-(-h // th))
        else:
            ntiles = 1
    return ntiles >= 16 and w * h >= 1_000_000
