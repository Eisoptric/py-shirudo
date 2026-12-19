"""GHSA-65pc-fj4g-8rjx / CVE-2026-45409: quadratic CPU use in idna.core.check_label.

For each CONTEXTO code point (U+0660..0669, U+06F0..06F9, U+30FB) check_label calls
valid_contexto(), which rescans the whole label, so a long label of such code points
costs O(N^2) Python-level work before any length check. The fix rejects over-long
labels up front.

The oracle measures work, not wall time: a trace counts Python line events executed
in idna/core.py during the call and aborts past a fixed budget (marked heavy). A
valid label (<= 63 code points) needs at most ~13k line events even if made entirely
of CONTEXTO code points; the exploit labels are thousands of code points long, so the
vulnerable release blows through the budget within a few dozen positions while the
fixed release rejects them in a handful of lines.
"""

import os
import sys

PAYLOAD_DESCRIPTION = (
    'a single DNS label. Either a JSON string (the label text), or an object with '
    'optional keys: "label": str (literal text), or "repeat": str with "count": int '
    '(the label is repeat*count, count capped at 1000000), plus optional "prefix" / '
    '"suffix": str wrapped around it, and "bytes": bool (default false; when true the '
    'label is UTF-8 encoded and passed as bytes). The oracle calls check_label(label).'
)

BENIGN = [
    "example",
    "münchen",
    "l·l",
    "・カタ",
    "日本語",
    "ελληνικά",
    "אב׳",
    "ا١٢٣",
    {"repeat": "a", "count": 63},
    {"label": "bücher", "bytes": True},
    "xn--nxasmq6b",
    "-leading-hyphen",
]

EXPLOITS = [
    {"repeat": "٠", "count": 4000},
    {"repeat": "・", "count": 4000, "suffix": "漢"},
    {"repeat": "۰", "count": 4000, "bytes": True},
]

_BUDGET = 150000
_MAX_COUNT = 1000000


class _WorkBudgetExceeded(BaseException):
    pass


def _s(v):
    if v is None:
        return ""
    return v if isinstance(v, str) else str(v)


def _norm(payload):
    as_bytes = False
    if isinstance(payload, dict):
        as_bytes = bool(payload.get("bytes", False))
        if "repeat" in payload:
            try:
                count = int(payload.get("count", 1))
            except (TypeError, ValueError):
                count = 1
            count = max(0, min(count, _MAX_COUNT))
            core = _s(payload.get("repeat")) * count
        else:
            core = _s(payload.get("label", ""))
        label = _s(payload.get("prefix", "")) + core + _s(payload.get("suffix", ""))
    else:
        label = _s(payload)
    if as_bytes:
        return label.encode("utf-8", "surrogatepass")
    return label


def setup(workdir):
    import idna.core as core
    path = os.path.realpath(core.__file__)
    if path.endswith((".pyc", ".pyo")):
        path = path[:-1]
    return {"core_file": path}


def invoke(func, ctx, payload):
    label = _norm(payload)
    core_file = ctx["core_file"]
    state = {"n": 0, "heavy": False}
    cache = {}

    def is_core(code):
        fn = code.co_filename
        if fn == core_file:
            return True
        try:
            return os.path.realpath(fn) == core_file
        except Exception:
            return False

    def local(frame, event, arg):
        if event == "line":
            state["n"] += 1
            if state["n"] > _BUDGET:
                state["heavy"] = True
                raise _WorkBudgetExceeded()
        return local

    def glob(frame, event, arg):
        code = frame.f_code
        ok = cache.get(code)
        if ok is None:
            ok = cache[code] = is_core(code)
        return local if ok else None

    prev = sys.gettrace()
    outcome = "ok"
    sys.settrace(glob)
    try:
        func(label)
    except _WorkBudgetExceeded:
        outcome = "aborted"
    except Exception:
        outcome = "error"
    finally:
        sys.settrace(prev)
    if state["heavy"]:
        outcome = "aborted"
    return {"outcome": outcome, "heavy": bool(state["heavy"])}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("heavy"))


def hostile(ctx, payload):
    try:
        label = _norm(payload)
    except Exception:
        return False
    if isinstance(label, (bytes, bytearray)):
        try:
            label = label.decode("utf-8")
        except Exception:
            return len(label) > 253
    return len(label) > 63
