"""CVE-2026-112394 / GHSA-4558-3h8r-v8xp: P;2L / P;4L raw decoders over-read.

ImagingRawDecode sizes a line as ceil(xsize*bits/8) bytes, but unpackP2L /
unpackP4L read 2 or 4 bit planes, each padded to ceil(xsize/8) bytes. For widths
that are not a multiple of 8 the decoder accepts buffers that are too short, and
the unpacker reads 1-3 bytes past the end of the caller's buffer, mixing those
bytes into the pixels of the last row(s).

How it is judged (by effect): the payload's data is handed over as a
memoryview slice of a larger buffer. The bytes right after the slice are set
to 0x00 on one run and 0xFF on another. If the decoded pixels differ between
the two runs, the decoder read memory beyond the data it was given.
Also, a P;2L/P;4L decode that succeeds although the data is shorter than the
planes need (planes * ceil(w/8) * h) is counted as exploited; the fix rejects it.
"""

import warnings

PAYLOAD_DESCRIPTION = (
    'an object {"size": [width, height], "mode": str (default "P"), '
    '"rawmode": str (default = mode), "data": hex string or list of byte values, '
    '"stride": int (optional), "ystep": int (optional)}. The oracle creates '
    "Image.new(mode, size) and calls Image.frombytes(im, data, 'raw', rawmode[, stride, ystep]) "
    "with data passed as a memoryview of exactly those bytes."
)

EXPLOITS = [
    {"size": [1, 4], "mode": "P", "rawmode": "P;2L", "data": "00000000"},
    {"size": [1, 8], "mode": "P", "rawmode": "P;4L", "data": "0000000000000000"},
    {"size": [12, 4], "mode": "P", "rawmode": "P;2L", "data": "000000000000000000000000"},
]

BENIGN = [
    {"size": [8, 1], "mode": "P", "rawmode": "P;2L", "data": "a55a"},
    {"size": [8, 3], "mode": "P", "rawmode": "P;2L", "data": "ff00f00f3cc3"},
    {"size": [16, 2], "mode": "P", "rawmode": "P;4L", "data": "0102030405060708f0e0d0c0b0a09080"},
    {"size": [8, 2], "mode": "P", "rawmode": "P;4L", "data": "8040201011223344"},
    {"size": [8, 1], "mode": "P", "rawmode": "P;2L", "data": "ffff0000"},
    {"size": [8, 2], "mode": "P", "rawmode": "P;2L", "data": "12345678", "stride": 0, "ystep": -1},
    {"size": [4, 2], "mode": "P", "rawmode": "P", "data": "0001020304050607"},
    {"size": [3, 2], "mode": "P", "rawmode": "P;4", "data": "12304560"},
    {"size": [5, 1], "mode": "P", "rawmode": "P;1", "data": "a8"},
    {"size": [10, 1], "mode": "P", "rawmode": "P;2", "data": "1b1be0"},
    {"size": [2, 2], "mode": "L", "rawmode": "L", "data": "00ff7f80"},
    {"size": [2, 1], "mode": "RGB", "rawmode": "RGB", "data": "ff000000ff00"},
]

_PLANES = {"P;2L": 2, "P;4L": 4}
_MAX_PIXELS = 1 << 20


def _norm(payload):
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    size = payload.get("size", [1, 1])
    if (not isinstance(size, (list, tuple)) or len(size) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in size)):
        raise ValueError("bad size")
    w, h = int(size[0]), int(size[1])
    if w < 0 or h < 0 or w > 65535 or h > 65535 or w * h > _MAX_PIXELS:
        raise ValueError("size out of range")
    mode = payload.get("mode", "P")
    if not isinstance(mode, str):
        raise ValueError("bad mode")
    rawmode = payload.get("rawmode", mode)
    if not isinstance(rawmode, str):
        raise ValueError("bad rawmode")
    data = payload.get("data", "")
    if isinstance(data, str):
        data = bytes.fromhex(data)
    elif isinstance(data, list):
        if not all(isinstance(b, int) and 0 <= b <= 255 for b in data):
            raise ValueError("bad data")
        data = bytes(data)
    else:
        raise ValueError("bad data")
    if len(data) > 1 << 24:
        raise ValueError("data too long")
    stride = payload.get("stride")
    ystep = payload.get("ystep")
    for v in (stride, ystep):
        if v is not None and (not isinstance(v, int) or isinstance(v, bool) or abs(v) > 1 << 20):
            raise ValueError("bad stride/ystep")
    return w, h, mode, rawmode, data, stride, ystep


def _needed(w, h, rawmode):
    planes = _PLANES.get(rawmode)
    if planes is None:
        return None
    return planes * ((w + 7) // 8) * h


def setup(workdir):
    return {"workdir": workdir}


def _run(func, w, h, mode, rawmode, data, stride, ystep, filler):
    from PIL import Image
    backing = bytearray(data) + bytearray([filler]) * 64
    view = memoryview(bytes(backing))[: len(data)]
    im = Image.new(mode, (w, h))
    args = [rawmode]
    if stride is not None or ystep is not None:
        args.append(0 if stride is None else stride)
        if ystep is not None:
            args.append(ystep)
    func(im, view, "raw", *args)
    return im.tobytes().hex()


def invoke(func, ctx, payload):
    w, h, mode, rawmode, data, stride, ystep = _norm(payload)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        a = _run(func, w, h, mode, rawmode, data, stride, ystep, 0x00)
        b = _run(func, w, h, mode, rawmode, data, stride, ystep, 0xFF)
    return {
        "size": [w, h],
        "mode": mode,
        "rawmode": rawmode,
        "data_len": len(data),
        "stride_override": bool(stride),
        "pixels": a,
        "pixels_alt": b,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    # Output depends on bytes beyond the supplied buffer: an over-read.
    if result.get("pixels") != result.get("pixels_alt"):
        return True
    # Decoder accepted fewer bytes than the bit planes require.
    try:
        w, h = result["size"]
        need = _needed(w, h, result["rawmode"])
        if need is not None and not result.get("stride_override") and w and h:
            if result["data_len"] < need:
                return True
    except Exception:
        return False
    return False


def hostile(ctx, payload):
    try:
        w, h, mode, rawmode, data, stride, ystep = _norm(payload)
    except Exception:
        return False
    need = _needed(w, h, rawmode)
    if need is None or w == 0 or h == 0:
        return False
    if w % 8 != 0 or stride:
        return True
    return len(data) < need
