"""Per-upatch circuit breaker and the handle a loaded upatch calls into."""

import collections
import threading
import time

from pyshirudo.errors import UpatchBlocked

# Errors that mean the patch itself is broken, as opposed to errors the
# patched function may legitimately raise.
PROGRAMMING_ERRORS = (
    TypeError, AttributeError, NameError, ImportError, RecursionError,
    AssertionError,
)


class Breaker:
    """Trips after ``threshold`` recorded faults within ``window`` seconds."""

    def __init__(self, threshold=3, window=60.0):
        self.threshold = threshold
        self.window = window
        self._hits = collections.deque()
        self._lock = threading.Lock()

    def record(self, now=None):
        now = time.monotonic() if now is None else now
        with self._lock:
            self._hits.append(now)
            while self._hits and now - self._hits[0] > self.window:
                self._hits.popleft()
            return len(self._hits) >= self.threshold


class Handle:
    """Injected into the target module's globals under a unique name.

    The installed code reaches ``Blocked`` and ``original`` through it, and
    reports every exception that leaves the upatch to ``on_exception``.
    """

    Blocked = UpatchBlocked

    def __init__(self, upatch_id, filename, original, breaker, on_block, on_trip, observe=False):
        self.observe = observe
        self.upatch_id = upatch_id
        self.filename = filename
        self.original = original
        self.breaker = breaker
        self._on_block = on_block
        self._on_trip = on_trip

    def _own(self, exc):
        """True if ``exc`` was raised by this upatch's own code; anything from
        ``original`` or a callee has a deeper frame elsewhere."""
        tb = exc.__traceback__
        if tb is None:
            return False
        while tb.tb_next is not None:
            tb = tb.tb_next
        return tb.tb_frame.f_code.co_filename == self.filename

    # Observe mode: the upatch decides, nothing is refused. The installed code
    # routes its calls of ``original`` through ``observed_call`` so that, when
    # it then raises Blocked, the result it already has is returned instead of
    # running the original a second time.

    def observed_call(self, box, *args, **kwargs):
        result = self.original(*args, **kwargs)
        if hasattr(result, "__await__") and hasattr(result, "cr_frame"):
            # A coroutine function: its result exists only once it is awaited.
            return self._recorded(box, result)
        box.append(result)
        return result

    async def _recorded(self, box, coroutine):
        result = await coroutine
        box.append(result)
        return result

    async def apassthrough(self, box, *args, **kwargs):
        return box[-1] if box else await self.original(*args, **kwargs)

    def observing(self, exc):
        try:
            return self.observe and isinstance(exc, UpatchBlocked) and self._own(exc)
        except Exception:
            return False

    def instead(self, exc):
        """The exception the caller is to see in place of this upatch's own
        refusal, or None. Must never raise."""
        try:
            if self.observe or not isinstance(exc, UpatchBlocked) or not self._own(exc):
                return None
            wanted = exc.instead
            if isinstance(wanted, type) and issubclass(wanted, Exception):
                wanted = wanted(str(exc))
            if isinstance(wanted, Exception) and not isinstance(wanted, UpatchBlocked):
                return wanted
        except Exception:
            pass
        return None

    def passthrough(self, box, *args, **kwargs):
        return box[-1] if box else self.original(*args, **kwargs)

    def on_exception(self, exc):
        # Runs on the application's thread, inside its request. Must never raise.
        try:
            if not self._own(exc):
                return
            if isinstance(exc, UpatchBlocked):
                self._on_block(exc)
            elif isinstance(exc, PROGRAMMING_ERRORS):
                if self.breaker.record():
                    self._on_trip(exc)
        except Exception:
            pass
