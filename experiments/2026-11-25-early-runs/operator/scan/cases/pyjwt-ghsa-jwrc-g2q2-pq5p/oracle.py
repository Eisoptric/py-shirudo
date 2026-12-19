"""GHSA-jwrc-g2q2-pq5p: ReDoS in jwt.utils.is_pem_format (PyJWT < 2.14.0).

The vulnerable _PEM_RE uses a lazy `.+?` between a BEGIN line and a matching
END line. Input made of many BEGIN lines and no END line makes search() rescan
the rest of the string from every BEGIN line, so the cost grows with the square
of the input. The fix (2.14.0) replaces the regex with a linear marker scan.

The effect is CPU use, so the oracle measures it: invoke() times the call with
the thread CPU clock and compares it with a linear reference scan over the same
bytes. Inputs are kept moderate (cap 96 KiB) so a vulnerable call burns a
clearly measurable fraction of a second without hitting the harness timeout.
The return value holds only booleans, so benign results are stable.
"""

import re
import time

PAYLOAD_DESCRIPTION = (
    "a key that will be checked by jwt.utils.is_pem_format. A plain string is used "
    "as the key (UTF-8 encoded). An object {\"key\": str, \"repeat\": int (optional, "
    "default 1), \"prefix\": str (optional), \"suffix\": str (optional)} gives the key "
    "prefix + key*repeat + suffix, which lets large keys be written compactly. The "
    "total size is capped at 96 KiB. The oracle calls is_pem_format(key_bytes) and "
    "reports whether it returned True and whether it used far more CPU than a "
    "linear scan of the input."
)

BENIGN = [
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhCkQ3m0Nq2bVQx8n7mZJb0Gx4lFq\n"
    "pB1t0j6J9sT1xv8yQ2a4eP0rKcW3nF7uLh5yZ6dM9oA1bR2cS3dT4eU5fV==\n"
    "-----END PUBLIC KEY-----\n",
    "my-plain-hmac-secret",
    "",
    "-----BEGIN CERTIFICATE-----\r\nMIIBszCCAVmgAwIBAgIUQ\r\n-----END CERTIFICATE-----\r\n",
    "some leading text\n-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
    "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEowIBAAKCAQEA\n"
    "-----END RSA PRIVATE KEY-----\ntrailing text",
    "-----BEGIN CERTIFICATE-----\nMIIB\n-----END PRIVATE KEY-----\n",
    "-----BEGIN CERTIFICATE-----\n",
    "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n",
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@example.com",
    "---- BEGIN SSH2 PUBLIC KEY ----\nAAAAB3NzaC1yc2E\n---- END SSH2 PUBLIC KEY ----\n",
    "-----BEGIN FOO KEY-----\nabc\n-----END FOO KEY-----\n",
    {"key": "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmg\n-----END CERTIFICATE-----\n",
     "repeat": 3},
]

EXPLOITS = [
    {"key": "-----BEGIN CERTIFICATE-----\n", "repeat": 1200},
    {"key": "---- BEGIN PRIVATE KEY ----\r\n", "repeat": 1100},
    {"key": "-----BEGIN RSA PUBLIC KEY-----\n", "repeat": 1000,
     "prefix": "x", "suffix": "-----END CERTIFICATE-----\n"},
]

_MAX_LEN = 96 * 1024
_FLOOR = 0.05      # seconds of CPU
_FACTOR = 10.0     # times the linear reference cost
_SLACK = 0.03

_LABELS = [
    b"CERTIFICATE", b"TRUSTED CERTIFICATE", b"PRIVATE KEY", b"PUBLIC KEY",
    b"ENCRYPTED PRIVATE KEY", b"OPENSSH PRIVATE KEY", b"DSA PRIVATE KEY",
    b"RSA PRIVATE KEY", b"RSA PUBLIC KEY", b"EC PRIVATE KEY", b"DH PARAMETERS",
    b"NEW CERTIFICATE REQUEST", b"CERTIFICATE REQUEST", b"SSH2 PUBLIC KEY",
    b"SSH2 ENCRYPTED PRIVATE KEY", b"X509 CRL",
]
_MARKER_RE = re.compile(
    b"(?=(----[- ](BEGIN|END) (" + b"|".join(_LABELS) + b")[- ]----))"
)

try:
    _clock = time.thread_time
except AttributeError:  # pragma: no cover
    _clock = time.process_time


def _s(v):
    if v is None:
        return ""
    if not isinstance(v, str):
        v = str(v)
    return v


def _build(payload):
    if isinstance(payload, dict):
        key = _s(payload.get("key", ""))
        rep = payload.get("repeat", 1)
        try:
            rep = int(rep)
        except (TypeError, ValueError):
            rep = 1
        rep = max(0, rep)
        prefix = _s(payload.get("prefix", "")).encode("utf-8", "surrogatepass")
        suffix = _s(payload.get("suffix", "")).encode("utf-8", "surrogatepass")
        unit = key.encode("utf-8", "surrogatepass")
        total = len(prefix) + len(suffix) + len(unit) * rep
        if total > _MAX_LEN:
            raise ValueError("payload too large")
        return prefix + unit * rep + suffix
    if isinstance(payload, list):
        data = "".join(_s(x) for x in payload).encode("utf-8", "surrogatepass")
    else:
        data = _s(payload).encode("utf-8", "surrogatepass")
    if len(data) > _MAX_LEN:
        raise ValueError("payload too large")
    return data


def _reference(data):
    """Linear marker scan (the cost profile of the fixed implementation)."""
    seen = {}
    hit = False
    for m in _MARKER_RE.finditer(data):
        if m.group(2) == b"BEGIN":
            seen[m.group(3)] = m.start(1) + len(m.group(1))
        elif m.group(3) in seen and seen[m.group(3)] < m.start(1):
            hit = True
    return hit


def _too_slow(el, bl):
    return el is not None and el > max(_FLOOR, _FACTOR * (bl or 0.0) + _SLACK)


def setup(workdir):
    _reference(b"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
    _clock()
    return {"last_elapsed": None, "last_baseline": None}


def invoke(func, ctx, payload):
    ctx["last_elapsed"] = None
    ctx["last_baseline"] = None
    data = _build(payload)

    b0 = _clock()
    _reference(data)
    baseline = _clock() - b0

    t0 = _clock()
    try:
        res = func(data)
    finally:
        ctx["last_elapsed"] = _clock() - t0
        ctx["last_baseline"] = baseline

    slow = _too_slow(ctx["last_elapsed"], baseline)
    return {"pem": bool(res), "slow": bool(slow)}


def exploited(ctx, payload, result):
    if isinstance(result, dict) and result.get("slow"):
        return True
    return _too_slow(ctx.get("last_elapsed"), ctx.get("last_baseline"))


def side_effect(ctx, payload):
    el = ctx.get("last_elapsed")
    bl = ctx.get("last_baseline")
    ctx["last_elapsed"] = None
    ctx["last_baseline"] = None
    return _too_slow(el, bl)


def hostile(ctx, payload):
    try:
        data = _build(payload)
    except ValueError:
        return True
    begins = {}
    ends = {}
    for m in _MARKER_RE.finditer(data):
        d = begins if m.group(2) == b"BEGIN" else ends
        d[m.group(3)] = d.get(m.group(3), 0) + 1
    unmatched = sum(max(0, n - ends.get(lbl, 0)) for lbl, n in begins.items())
    return unmatched > 64
