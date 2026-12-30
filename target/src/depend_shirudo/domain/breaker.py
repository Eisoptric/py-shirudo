"""Per-upatch circuit breaker and the handle a loaded upatch calls into."""

import collections
import sys
import threading
import time

from depend_shirudo.errors import UpatchBlocked

class Breaker:
    """Trips after ``threshold`` faults within ``window`` seconds, if they are
    at least ``share`` of the calls made in that time.

    The share is there because of who sends the calls. A upatch that does not
    work fails on ordinary traffic, so on a good part of it. One odd input
    that makes it fail, sent three times by somebody who wants it gone, is a
    small part as long as others use the function too; those calls fail, and
    the upatch stays."""

    def __init__(self, threshold=3, window=60.0, share=0.1):
        self.threshold = threshold
        self.window = window
        self.share = share
        self._hits = collections.deque()
        self._samples = collections.deque([(float("-inf"), 0)])   # (when, calls until then)
        self._lock = threading.Lock()

    def sample(self, calls, now=None):
        """Remember how many calls there were by now. The engine does so on every pass."""
        now = time.monotonic() if now is None else now
        with self._lock:
            self._samples.append((now, calls))
            # Keep one from before the window: the count it began with.
            while len(self._samples) > 1 and self._samples[1][0] <= now - self.window:
                self._samples.popleft()

    def record(self, calls=0, now=None):
        now = time.monotonic() if now is None else now
        with self._lock:
            self._hits.append(now)
            while self._hits and now - self._hits[0] > self.window:
                self._hits.popleft()
            return (len(self._hits) >= self.threshold
                    and len(self._hits) >= self.share * (calls - self._samples[0][1]))


class Call:
    """One call in observe mode: its arguments as the caller gave them, and
    what ``original`` did with them if the upatch got that far."""

    __slots__ = ("args", "kwargs", "outcome")

    def __init__(self, args, kwargs):
        self.args = args
        self.kwargs = kwargs
        self.outcome = None      # (True, result) or (False, exception)


class Handle:
    """Injected into the target module's globals under a unique name.

    The installed code reaches ``Blocked`` and ``original`` through it, and
    reports every exception that leaves the upatch to it. Such an exception
    is one of four things:

    - a refusal: ``Blocked``, raised by this upatch;
    - the original function's own, passing through;
    - one the upatch raises with a ``raise`` statement, as an upatch does that
      repeats the fixed function's body: ``deliberate`` has marked it;
    - anything else is a fault: the upatch itself does not work.
    """

    Blocked = UpatchBlocked

    def __init__(self, upatch_id, filename, original, breaker, on_block, on_trip, observe=False,
                 on_fault=lambda exc: None):
        self.observe = observe
        self.upatch_id = upatch_id
        self.filename = filename
        self.original = original
        self.breaker = breaker
        self._on_block = on_block
        self._on_trip = on_trip
        self._on_fault = on_fault
        self._code = getattr(original, "__code__", None)
        self.calls = 0      # not locked: threads may lose a few, never add one

    def _own(self, exc):
        """True if ``exc`` was raised by this upatch's own code; anything from
        ``original`` or a callee has a deeper frame elsewhere."""
        tb = exc.__traceback__
        if tb is None:
            return False
        while tb.tb_next is not None:
            tb = tb.tb_next
        return tb.tb_frame.f_code.co_filename == self.filename

    def _from_original(self, exc):
        """True if ``exc`` passed through the original function on its way."""
        tb = exc.__traceback__
        while tb is not None:
            if tb.tb_frame.f_code is self._code:
                return True
            tb = tb.tb_next
        if isinstance(exc, RecursionError):
            # The stack is full. If the original is further up in it, the input
            # nests that deep, and which function noticed is chance.
            frame = sys._getframe()
            while frame is not None:
                if frame.f_code is self._code:
                    return True
                frame = frame.f_back
        return False

    def deliberate(self, exc):
        """Every ``raise X`` in a upatch is compiled as ``raise
        <handle>.deliberate(X)``."""
        if isinstance(exc, type) and issubclass(exc, BaseException):
            exc = exc()
        try:
            exc.__depend_shirudo_deliberate__ = True
        except Exception:
            pass
        return exc

    def _is_fault(self, exc):
        return not (isinstance(exc, UpatchBlocked) or self._from_original(exc)
                    or getattr(exc, "__depend_shirudo_deliberate__", False))

    def called(self):
        self.calls += 1

    # Observe mode: the upatch decides, nothing is refused, and a upatch that
    # does not work harms no call. The installed code routes its calls of
    # ``original`` through ``observed_call``, so that a result it already has
    # is returned instead of running the original a second time.

    def begin(self, *args, **kwargs):
        self.calls += 1
        return Call(args, kwargs)

    def observed_call(self, call, *args, **kwargs):
        try:
            result = self.original(*args, **kwargs)
        except Exception as exc:
            if self._from_original(exc):   # else the upatch called it wrongly
                call.outcome = (False, exc)
            raise
        if hasattr(result, "__await__") and hasattr(result, "cr_frame"):
            # A coroutine function: its result exists only once it is awaited.
            return self._recorded(call, result)
        call.outcome = (True, result)
        return result

    async def _recorded(self, call, coroutine):
        try:
            result = await coroutine
        except Exception as exc:
            if self._from_original(exc):   # else the upatch called it wrongly
                call.outcome = (False, exc)
            raise
        call.outcome = (True, result)
        return result

    def observing(self, exc):
        """True if the caller is to get the original's answer instead."""
        try:
            if not self.observe:
                return False
            if isinstance(exc, UpatchBlocked):
                return self._own(exc)
            return self._is_fault(exc)
        except Exception:
            return False

    @staticmethod
    def _answer(call):
        worked, value = call.outcome
        if worked:
            return value
        raise value

    def passthrough(self, call):
        return self._answer(call) if call.outcome else self.original(*call.args, **call.kwargs)

    async def apassthrough(self, call):
        return self._answer(call) if call.outcome else await self.original(*call.args, **call.kwargs)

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

    def on_exception(self, exc):
        # Runs on the application's thread, inside its request. Must never raise.
        try:
            if isinstance(exc, UpatchBlocked):
                if self._own(exc):
                    self._on_block(exc)
            elif self._is_fault(exc):
                self._on_fault(exc)
                if self.breaker.record(self.calls):
                    self._on_trip(exc)
        except Exception:
            pass
