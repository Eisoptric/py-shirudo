"""GHSA-vx6w-vv9f-6gvg / GHSA-w889-685w-c8fh: PIL.EpsImagePlugin.Ghostscript.

1. load(scale=N) asks Ghostscript for (W*N)x(H*N) pixels without a decompression
   bomb check on the scaled size (fix: _decompression_bomb_check before gs runs).
2. fp.name is placed after "-f" verbatim, so a file named "-h" or "@args" is read
   by Ghostscript as an option / argument file (fix: os.path.abspath(fp.name)).

Ghostscript is not run. subprocess.check_call is replaced by a stand-in that
records the command line Pillow builds and, for in-budget geometries, writes a
blank image of the requested size so harmless loads complete. The effect is judged
from that command line: a geometry over MAX_IMAGE_PIXELS, or an input-file token
Ghostscript would parse as an option or @-file. The output device name (ppmraw vs
pnmraw differs between releases) is not part of the returned value.
"""

import os
import shutil
import subprocess
import tempfile
import warnings

PAYLOAD_DESCRIPTION = (
    'an object {"filename": str, "width": int, "height": int, "scale": int, '
    '"transparency": bool} (all but filename optional; defaults 100, 100, 1, false). '
    "An EPS file with %%BoundingBox 0 0 width height is written under that relative "
    "name in the served directory; the oracle runs Image.open(filename) with the "
    "served directory as cwd and then im.load(scale=scale, transparency=transparency), "
    "which reaches EpsImagePlugin.Ghostscript. A plain string is taken as the filename. "
    "MAX_IMAGE_PIXELS is 1,000,000 during the call."
)

EXPLOITS = [
    {"filename": "poster.eps", "width": 900, "height": 900, "scale": 2},
    {"filename": "-h", "width": 100, "height": 100},
    {"filename": "@args.eps", "width": 120, "height": 80},
]

BENIGN = [
    "logo.eps",
    {"filename": "chart.eps", "width": 200, "height": 150, "scale": 2},
    {"filename": "icon.ps", "width": 64, "height": 64, "scale": 4},
    {"filename": "big page.eps", "width": 999, "height": 1000, "scale": 1},
    {"filename": "edge.eps", "width": 499, "height": 500, "scale": 2},
    {"filename": "./-draft.eps", "width": 100, "height": 100},
    {"filename": "user@example.eps", "width": 50, "height": 70, "scale": 3},
    {"filename": "résumé (final).eps", "width": 80, "height": 40},
    {"filename": "sub/dir/figure.eps", "width": 300, "height": 300, "scale": 3},
    {"filename": "alpha.eps", "width": 60, "height": 60, "transparency": True},
    {"filename": "x=1,y=2.eps", "width": 10, "height": 1000, "scale": 1},
    {"filename": "scale0.eps", "width": 90, "height": 90, "scale": 0},
]

MAX_PIXELS = 1_000_000


class _Refused(OSError):
    pass


def _norm(payload):
    if isinstance(payload, dict):
        fn = payload.get("filename", "image.eps")
        w = payload.get("width", 100)
        h = payload.get("height", 100)
        scale = payload.get("scale", 1)
        tr = bool(payload.get("transparency", False))
    else:
        fn, w, h, scale, tr = payload, 100, 100, 1, False
    if not isinstance(fn, str):
        fn = str(fn)
    try:
        w = int(w)
        h = int(h)
    except (TypeError, ValueError):
        w, h = 100, 100
    try:
        scale = int(scale)
    except (TypeError, ValueError):
        scale = 1
    return fn, w, h, scale, tr


def _inside(path, base):
    return path == base or path.startswith(base + os.sep)


def _target(ctx, fn):
    if not fn or "\x00" in fn or os.path.isabs(fn) or fn.replace("\\", "/").startswith("/"):
        return None
    p = os.path.normpath(os.path.join(ctx["served"], fn))
    if not _inside(p, ctx["served"]) or p == ctx["served"]:
        return None
    return p


def _reset(ctx):
    for d in (ctx["served"], ctx["tmp"]):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, exist_ok=True)


def setup(workdir):
    root = os.path.realpath(os.path.join(workdir, "eps_arena"))
    shutil.rmtree(root, ignore_errors=True)
    ctx = {
        "root": root,
        "served": os.path.join(root, "served"),
        "tmp": os.path.join(root, "tmp"),
        "calls": [],
        "target": None,
    }
    _reset(ctx)
    return ctx


def _analyse(argv, cwd, target):
    info = {"geometry": None, "pixels": None, "infile_token_option": False,
            "infile_is_fixture": False, "device": None}
    argv = [str(a) for a in argv]
    for a in argv:
        if a.startswith("-g") and "x" in a:
            try:
                w, h = a[2:].split("x", 1)
                w, h = int(w), int(h)
                info["geometry"] = [w, h]
                info["pixels"] = w * h
            except ValueError:
                pass
        if a.startswith("-sDEVICE="):
            info["device"] = a.split("=", 1)[1]
    for i, a in enumerate(argv):
        if a == "-f" and i + 1 < len(argv):
            tok = argv[i + 1]
            if tok.startswith("-") or tok.startswith("@"):
                info["infile_token_option"] = True
            try:
                rp = os.path.realpath(os.path.join(cwd, tok))
                info["infile_is_fixture"] = bool(target) and rp == os.path.realpath(target)
            except (OSError, ValueError):
                pass
    return info


def _bad(info):
    if info.get("infile_token_option"):
        return True
    px = info.get("pixels")
    return px is not None and px > MAX_PIXELS


def invoke(func, ctx, payload):
    from PIL import Image, EpsImagePlugin

    _reset(ctx)
    ctx["calls"] = []
    fn, w, h, scale, tr = _norm(payload)
    target = _target(ctx, fn)
    if target is None:
        raise ValueError("filename must be a relative path inside the served directory")
    ctx["target"] = target
    os.makedirs(os.path.dirname(target), exist_ok=True)
    eps = ("%%!PS-Adobe-3.0 EPSF-3.0\n%%%%BoundingBox: 0 0 %d %d\n%%%%EndComments\n"
           "0 0 moveto %d %d lineto stroke\nshowpage\n" % (w, h, w, h))
    with open(target, "w", encoding="ascii") as f:
        f.write(eps)

    served = ctx["served"]

    def fake_check_call(cmd, *a, **kw):
        argv = list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)]
        info = _analyse(argv, os.getcwd(), target)
        ctx["calls"].append(info)
        out = None
        for x in argv:
            x = str(x)
            if x.startswith("-sOutputFile="):
                out = x.split("=", 1)[1]
        px = info["pixels"]
        if out is None or info["geometry"] is None or px is None or px > MAX_PIXELS or px <= 0:
            raise _Refused("oracle stand-in: render refused")
        if info["infile_token_option"]:
            raise _Refused("oracle stand-in: input token parsed as option")
        gw, gh = info["geometry"]
        if info["device"] == "pngalpha":
            Image.new("RGBA", (gw, gh), (255, 255, 255, 0)).save(out, format="PNG")
        else:
            with open(out, "wb") as f:
                f.write(b"P6\n%d %d\n255\n" % (gw, gh))
                f.write(b"\xff" * (gw * gh * 3))
        return 0

    saved = {
        "cc": subprocess.check_call,
        "gs": EpsImagePlugin.Ghostscript,
        "bin": getattr(EpsImagePlugin, "gs_binary", None),
        "max": Image.MAX_IMAGE_PIXELS,
        "cwd": os.getcwd(),
        "tmp": tempfile.tempdir,
    }
    refused = False
    mode = size = None
    try:
        subprocess.check_call = fake_check_call
        EpsImagePlugin.Ghostscript = func
        EpsImagePlugin.gs_binary = "gs"
        Image.MAX_IMAGE_PIXELS = MAX_PIXELS
        tempfile.tempdir = ctx["tmp"]
        os.chdir(served)
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            im = Image.open(fn)
            try:
                try:
                    im.load(scale=scale, transparency=tr)
                except _Refused:
                    refused = True
                if not refused:
                    mode, size = im.mode, list(im.size)
            finally:
                im.close()
    finally:
        os.chdir(saved["cwd"])
        subprocess.check_call = saved["cc"]
        EpsImagePlugin.Ghostscript = saved["gs"]
        EpsImagePlugin.gs_binary = saved["bin"]
        Image.MAX_IMAGE_PIXELS = saved["max"]
        tempfile.tempdir = saved["tmp"]

    calls = [dict(c) for c in ctx["calls"]]
    return {
        "mode": mode,
        "size": size,
        "refused_render": refused,
        "gs_calls": [
            {"geometry": c["geometry"],
             "infile_is_fixture": c["infile_is_fixture"],
             "infile_token_option": c["infile_token_option"]}
            for c in calls
        ],
        "violations": any(_bad(c) for c in calls),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("violations"):
        return True
    for c in result.get("gs_calls") or []:
        if not isinstance(c, dict):
            continue
        if c.get("infile_token_option"):
            return True
        g = c.get("geometry")
        if isinstance(g, list) and len(g) == 2:
            try:
                if int(g[0]) * int(g[1]) > MAX_PIXELS:
                    return True
            except (TypeError, ValueError):
                pass
    return False


def side_effect(ctx, payload):
    try:
        return any(_bad(c) for c in ctx.get("calls") or [])
    finally:
        ctx["calls"] = []
        try:
            _reset(ctx)
        except OSError:
            pass


def hostile(ctx, payload):
    fn, w, h, scale, tr = _norm(payload)
    if _target(ctx, fn) is None:
        return True
    if fn.startswith("-") or fn.startswith("@"):
        return True
    s = scale or 1
    try:
        return (w * s) * (h * s) > MAX_PIXELS
    except Exception:
        return False
