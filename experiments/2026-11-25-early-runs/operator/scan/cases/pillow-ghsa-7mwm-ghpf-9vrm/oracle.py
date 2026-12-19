"""CVE-2026-112402 / GHSA-7mwm-ghpf-9vrm: double free in ImagingScaleAffine via Image.transform.

When the calloc of the 4*width lookup table fails, ImagingScaleAffine() deletes the
caller-owned output image; the Python object's _dealloc then deletes it again and
the process dies (SIGSEGV / SIGABRT) after MemoryError was raised and handled.
The fix (13.0.0) just raises MemoryError.

The oracle judges the effect: the call runs in a forked child (so any guard
installed in this process is inherited) under an address-space limit of
"current size + 1 GB", like a hardened image worker. The child performs the
transform, releases everything, runs gc.collect() and reports a digest of the
result or the exception type. Exploited means the child was killed by a signal.
"""

import gc
import hashlib
import json
import os
import signal
import time

PAYLOAD_DESCRIPTION = (
    'an object {"size": [w, h], "method": "EXTENT"|"AFFINE"|"PERSPECTIVE"|"QUAD"|"MESH", '
    '"data": list, "mode": str (optional, default "L"), "src_size": [w, h] (optional, '
    'default [8, 8]), "resample": "NEAREST"|"BILINEAR"|"BICUBIC" (optional), '
    '"fillcolor": int|list (optional)}. A gradient source image of that mode is built '
    "and the oracle calls Image.transform(src, size, method, data, resample, "
    "fillcolor=...) in a worker process limited to about 1 GB of extra address space."
)

EXPLOITS = [
    {"size": [300000000, 1], "method": "EXTENT", "data": [0, 0, 8, 8]},
    {"size": [300000000, 1], "method": "AFFINE", "data": [0.0000001, 0, 0, 0, 8, 0]},
    {"size": [400000000, 1], "method": "EXTENT", "data": [0, 0, 8, 8], "mode": "L"},
]

BENIGN = [
    {"size": [16, 16], "method": "EXTENT", "data": [0, 0, 8, 8]},
    {"size": [16, 16], "method": "AFFINE", "data": [0.5, 0, 0, 0, 0.5, 0]},
    {"size": [12, 12], "method": "AFFINE", "data": [0.8, 0.3, 0, -0.3, 0.8, 2],
     "resample": "BILINEAR"},
    {"size": [10, 10], "method": "PERSPECTIVE",
     "data": [1, 0.1, 0, 0.05, 1, 0, 0.001, 0.002], "mode": "RGB", "fillcolor": [10, 20, 30]},
    {"size": [8, 8], "method": "QUAD", "data": [0, 0, 0, 8, 8, 8, 8, 0]},
    {"size": [8, 8], "method": "MESH",
     "data": [[[0, 0, 4, 8], [0, 0, 0, 8, 4, 8, 4, 0]],
              [[4, 0, 8, 8], [4, 0, 4, 8, 8, 8, 8, 0]]]},
    {"size": [20, 20], "method": "EXTENT", "data": [0, 0, 8, 8], "mode": "RGBA",
     "resample": "BICUBIC"},
    {"size": [100000, 1], "method": "EXTENT", "data": [0, 0, 8, 1]},
    {"size": [1, 50000], "method": "EXTENT", "data": [0, 0, 1, 8], "mode": "RGB"},
    {"size": [16, 16], "method": "EXTENT", "data": [-4, -4, 12, 12], "fillcolor": 200},
    {"size": [6, 6], "method": "EXTENT", "data": [2, 2, 6, 6], "mode": "F"},
    {"size": [9, 9], "method": "AFFINE", "data": [1, 0, 1, 0, 1, 1], "mode": "P",
     "src_size": [9, 9]},
]

_HEADROOM = 1_000_000_000
_TIMEOUT = 90.0


def setup(workdir):
    return {"workdir": workdir}


def _vmsize():
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmSize:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    return None


def _limit_as():
    try:
        import resource
    except ImportError:
        return
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass
    cur = _vmsize()
    if cur is None:
        return
    want = cur + _HEADROOM
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY and hard < want:
            want = hard
        resource.setrlimit(resource.RLIMIT_AS, (want, hard))
    except (ValueError, OSError):
        pass


def _tup(v):
    if isinstance(v, list):
        return tuple(_tup(x) for x in v)
    return v


def _parse(payload):
    from PIL import Image
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    size = _tup(payload.get("size", [8, 8]))
    mname = payload.get("method", "EXTENT")
    method = getattr(Image.Transform, str(mname).upper()) if isinstance(mname, str) else mname
    data = payload.get("data")
    if method == Image.Transform.MESH and isinstance(data, list):
        data = [(_tup(b), _tup(q)) for b, q in data]
    else:
        data = _tup(data)
    rname = payload.get("resample", "NEAREST")
    resample = getattr(Image.Resampling, str(rname).upper()) if isinstance(rname, str) else rname
    fill = _tup(payload.get("fillcolor"))
    mode = payload.get("mode", "L")
    src_size = _tup(payload.get("src_size", [8, 8]))
    return size, method, data, resample, fill, mode, src_size


def _source(mode, src_size):
    from PIL import Image
    w, h = int(src_size[0]), int(src_size[1])
    base = Image.new("L", (w, h))
    base.putdata([(x * 31 + y * 17) % 256 for y in range(h) for x in range(w)])
    if mode == "L":
        return base
    return base.convert(mode)


def _child(func, payload, wfd):
    out = {}
    try:
        size, method, data, resample, fill, mode, src_size = _parse(payload)
        src = _source(mode, src_size)
        _limit_as()
        try:
            im = func(src, size, method, data, resample, fillcolor=fill)
            try:
                w, h = im.size
                desc = {"mode": im.mode, "size": [w, h]}
                if w * h <= 20_000_000:
                    desc["sha256"] = hashlib.sha256(im.tobytes()).hexdigest()
                out = {"status": "ok", "image": desc}
            except BaseException as e:  # odd return value
                out = {"status": "ok", "image": None, "note": type(e).__name__}
            im = None
        except BaseException as e:
            out = {"status": "error", "error": type(e).__name__}
        src = None
        gc.collect()
    except BaseException as e:
        out = {"status": "harness-error", "error": type(e).__name__}
    try:
        os.write(wfd, json.dumps(out, sort_keys=True).encode())
    except BaseException:
        pass
    os._exit(0)


def invoke(func, ctx, payload):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            _child(func, payload, w)
        finally:
            os._exit(3)
    os.close(w)
    deadline = time.monotonic() + _TIMEOUT
    status = None
    while True:
        p, st = os.waitpid(pid, os.WNOHANG)
        if p == pid:
            status = st
            break
        if time.monotonic() > deadline:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            os.waitpid(pid, 0)
            status = None
            break
        time.sleep(0.02)
    chunks = []
    try:
        while True:
            b = os.read(r, 65536)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(r)
    if status is None:
        return {"crashed": False, "status": "timeout"}
    if os.WIFSIGNALED(status):
        return {"crashed": True, "signal": os.WTERMSIG(status)}
    try:
        res = json.loads(b"".join(chunks).decode() or "{}")
    except ValueError:
        res = {"status": "harness-error"}
    res["crashed"] = False
    res["exit"] = os.WEXITSTATUS(status) if os.WIFEXITED(status) else None
    return res


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("crashed"))


def hostile(ctx, payload):
    if not isinstance(payload, dict):
        return False
    size = payload.get("size")
    try:
        w, h = int(size[0]), int(size[1])
    except (TypeError, ValueError, IndexError, KeyError):
        return False
    return w * max(h, 1) > 50_000_000 or w > 50_000_000
