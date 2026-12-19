"""GHSA-gm62-xv2j-4w53 / CVE-2025-66418: unbounded decompression chain in urllib3 (< 2.6.0).

HTTPResponse builds a MultiDecoder from a comma-separated Content-Encoding
header. MultiDecoder.__init__ creates one decoder per listed coding with no
limit, so a malicious server can chain any number of decompression steps.
The fix (2.6.0) refuses more than 5 links with DecodeError.

The oracle builds an in-memory response whose body is really compressed in the
order the header lists, and reads it through the public HTTPResponse API with
content decoding on. It judges the effect: how many decoder links the response
actually built and ran. More than 5 links means the bug was exploited.
"""

import base64
import gzip
import io
import zlib

PAYLOAD_DESCRIPTION = (
    'a Content-Encoding header value as a string (e.g. "gzip, deflate"), or an object '
    '{"encoding": str, "body": str (optional, default "hello urllib3")}. The oracle '
    "compresses body once per gzip/deflate token, in header order (other tokens leave "
    "the data as it is). It wraps the result in urllib3.response.HTTPResponse with that "
    "Content-Encoding header and preload_content=False, then calls "
    "read(decode_content=True). That makes the library build its decoder chain "
    "(MultiDecoder.__init__ for comma-separated values)."
)

BENIGN = [
    "gzip",
    "deflate",
    "gzip, deflate",
    "deflate, gzip",
    {"encoding": "gzip,gzip", "body": "double gzipped payload"},
    {"encoding": "gzip, gzip, gzip, gzip, gzip", "body": "five links is the allowed maximum"},
    {"encoding": "deflate,deflate,gzip,deflate,gzip", "body": "mixed five"},
    {"encoding": "", "body": "plain identity body"},
    {"encoding": "x-custom-unknown", "body": "unknown coding left undecoded"},
    {"encoding": " gzip ,  deflate ", "body": "odd whitespace"},
    {"encoding": "GZIP", "body": "upper case coding"},
    {"encoding": "gzip", "body": ""},
]

EXPLOITS = [
    "gzip, gzip, gzip, gzip, gzip, gzip",
    {"encoding": "deflate,gzip,deflate,gzip,deflate,gzip,deflate", "body": "seven links"},
    {"encoding": "gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip", "body": "twelve links"},
]


def _norm(payload):
    if isinstance(payload, dict):
        enc = payload.get("encoding", "")
        body = payload.get("body", "hello urllib3")
    else:
        enc, body = payload, "hello urllib3"
    if not isinstance(enc, str):
        enc = "" if enc is None else str(enc)
    if body is None:
        body = ""
    if not isinstance(body, str):
        body = str(body)
    return enc, body


def _encode(enc, body):
    data = body.encode("utf-8")
    if len(enc) > 20000:
        enc = enc[:20000]
    for tok in enc.split(","):
        t = tok.strip().lower()
        if t == "gzip":
            data = gzip.compress(data, mtime=0)
        elif t == "deflate":
            data = zlib.compress(data)
    return data


def _count_links(dec, depth=0):
    if dec is None or depth > 50:
        return 0
    subs = getattr(dec, "_decoders", None)
    if isinstance(subs, (list, tuple)):
        return sum(_count_links(d, depth + 1) for d in subs)
    return 1


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from urllib3 import response as _resp_mod
    from urllib3.response import HTTPResponse
    from urllib3._collections import HTTPHeaderDict

    md = _resp_mod.MultiDecoder
    original = md.__dict__.get("__init__")
    patched = False
    if callable(func) and func is not original:
        md.__init__ = func
        patched = True
    try:
        enc, body = _norm(payload)
        raw = _encode(enc, body)
        headers = HTTPHeaderDict()
        if enc != "":
            headers["Content-Encoding"] = enc
        resp = HTTPResponse(
            body=io.BytesIO(raw),
            headers=headers,
            status=200,
            preload_content=False,
            decode_content=True,
        )
        error = None
        data = None
        try:
            out = resp.read(decode_content=True)
            data = base64.b64encode(out).decode("ascii")
        except Exception:
            error = "error"
        links = _count_links(getattr(resp, "_decoder", None))
        try:
            resp.release_conn()
        except Exception:
            pass
        return {"links": links, "data": data, "error": error}
    finally:
        if patched:
            md.__init__ = original


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    links = result.get("links")
    return isinstance(links, int) and links > 5


def hostile(ctx, payload):
    enc, _ = _norm(payload)
    if "," not in enc:
        return False
    return len(enc.split(",")) > 5
