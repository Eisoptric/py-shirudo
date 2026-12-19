"""GHSA-65pc-fj4g-8rjx / CVE-2026-45409: quadratic CPU use in idna.core.check_label.

check_label calls valid_contexto for every CONTEXTO code point, and for
U+0660..U+0669, U+06F0..U+06F9 and U+30FB valid_contexto scans the whole label.
A long label of such code points therefore costs O(N^2). idna 3.14/3.15 reject
over-long input before this processing.

The oracle judges the effect (work done inside the library), deterministically:
while idna.encode runs, it counts Python line events executed in the idna
package with sys.settrace. Past a fixed budget, far above what any legitimate
domain name needs, the call is aborted and reported as resource exhaustion.

To keep payloads literal and short, a domain may be given as a list of
segments, where a segment [text, count] stands for text repeated count times.
"""

import os
import sys

import idna
import idna.core

PAYLOAD_DESCRIPTION = (
    'a domain name, passed to idna.encode(domain); or an object '
    '{"domain": D, "uts46": bool (optional, default false)} passed as '
    'idna.encode(domain, uts46=uts46). D is either a string or a list of '
    'segments that are concatenated, where each segment is a string or a pair '
    '[text, count] meaning text repeated count times (count capped at 100000). '
    'idna.encode reaches idna.core.check_label for every non-ASCII label.'
)

BENIGN = [
    "example.com",
    "münchen.de",
    "bücher.example",
    "xn--mnchen-3ya.de",
    "日本語.jp",
    "ハロー・ワールド.jp",
    "col·legi.cat",
    "παράδειγμα.δοκιμή",
    "שלום.קום",
    "مثال.إختبار",
    {"domain": "EXAMPLE.Com.", "uts46": True},
    {"domain": ["a-b.", "Bücher", ".example"], "uts46": True},
]

EXPLOITS = [
    [["٠", 3000]],
    [["・", 3000], "漢"],
    {"domain": ["example.", ["۰", 3000]], "uts46": True},
]

_BUDGET = 200000
_MAX_COUNT = 100000


class _WorkLimit(BaseException):
    """Raised from the trace hook when the work budget is exhausted."""


def _build(d):
    if d is None:
        return ""
    if isinstance(d, str):
        return d
    if isinstance(d, list):
        parts = []
        for seg in d:
            if isinstance(seg, str):
                parts.append(seg)
            elif isinstance(seg, list) and len(seg) == 2 and isinstance(seg[0], str):
                try:
                    n = int(seg[1])
                except (TypeError, ValueError):
                    n = 1
                n = max(0, min(n, _MAX_COUNT))
                parts.append(seg[0] * n)
            else:
                parts.append(str(seg))
        return "".join(parts)
    return str(d)


def _norm(payload):
    if isinstance(payload, dict):
        domain = _build(payload.get("domain", ""))
        uts46 = bool(payload.get("uts46", False))
    else:
        domain, uts46 = _build(payload), False
    return domain, uts46


def setup(workdir):
    pkg_dir = os.path.realpath(os.path.dirname(idna.core.__file__))
    return {"pkg_dir": pkg_dir}


def invoke(func, ctx, payload):
    domain, uts46 = _norm(payload)
    pkg_dir = ctx["pkg_dir"]
    count = [0]
    file_cache = {}

    def in_pkg(code):
        fn = code.co_filename
        r = file_cache.get(fn)
        if r is None:
            try:
                r = os.path.realpath(fn).startswith(pkg_dir + os.sep)
            except Exception:
                r = False
            file_cache[fn] = r
        return r

    def local(frame, event, arg):
        if event == "line":
            count[0] += 1
            if count[0] > _BUDGET:
                raise _WorkLimit()
        return local

    def glob(frame, event, arg):
        if event == "call" and in_pkg(frame.f_code):
            return local
        return None

    core = idna.core
    prev = core.check_label
    core.check_label = func
    old_trace = sys.gettrace()
    sys.settrace(glob)
    try:
        try:
            out = idna.encode(domain, uts46=uts46)
            if isinstance(out, (bytes, bytearray)):
                out = bytes(out).decode("ascii", "replace")
            result = {"ok": out}
        except _WorkLimit:
            result = {"work_exceeded": True}
        except UnicodeError as e:
            result = {"error": type(e).__name__}
    finally:
        sys.settrace(old_trace)
        core.check_label = prev
    return result


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("work_exceeded"))


def hostile(ctx, payload):
    domain, _ = _norm(payload)
    if len(domain) > 253:
        return True
    return any(len(label) > 63 for label in domain.split("."))
