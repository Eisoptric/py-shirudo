"""An opt-in, in-process call boundary for trusted, pre-verified R1 snapshots.

There is no loader, transport or authority to approve an update here. A slot
belongs to one target. Hold its bound method across updates, or pin a snapshot
at the start of a request to use that exact revision throughout the request.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import re
from threading import Lock
from typing import ParamSpec, TypeVar

_P = ParamSpec("_P")
_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class Decision:
    generation: int
    mode: str
    decision: str


class GuardFault(Exception):
    """A malformed label is a guard fault, never a successful refusal."""


class GuardBlocked(Exception):
    """The slot refused the call before the original function ran."""

    def __init__(self, event: Decision):
        self.event = event
        super().__init__(f"guard refused call at generation {event.generation}")


@dataclass(frozen=True, slots=True)
class Snapshot:
    generation: int
    mode: str
    limit: int
    prefix: str
    _on_decision: Callable[[Decision], None] | None = field(repr=False, compare=False)

    def call(self, label: str, original: Callable[_P, _T], /,
             *args: _P.args, **kwargs: _P.kwargs) -> _T:
        """Evaluate this revision, report a redacted decision, then call at most once."""
        action = "pass"
        if self.mode != "off":
            try:
                if type(label) is not str:
                    raise TypeError("expected a string label")
                if len(label.encode("utf-8")) > self.limit or label.startswith(self.prefix):
                    action = "would_block" if self.mode == "observe" else "blocked"
            except (TypeError, UnicodeError):
                action = "fault"
        event = Decision(self.generation, self.mode, action)
        if self._on_decision is not None:
            try:
                self._on_decision(event)
            except Exception:
                # A reporting failure must not change the application's decision.
                pass
        if action == "fault" and self.mode == "enforce":
            raise GuardFault("guard could not evaluate the label")
        if action == "blocked":
            raise GuardBlocked(event)
        return original(*args, **kwargs)

    async def acall(self, label: str, original: Callable[_P, Awaitable[_T]], /,
                    *args: _P.args, **kwargs: _P.kwargs) -> _T:
        return await self.call(label, original, *args, **kwargs)


class GuardSlot:
    """A stable entry point that swaps the entire guard under one short lock."""

    def __init__(self, on_decision: Callable[[Decision], None] | None = None):
        self._lock = Lock()
        self._writers = Lock()
        self._owner = None
        self._current = Snapshot(0, "off", 0, "-", on_decision)

    def pin(self) -> Snapshot:
        with self._lock:
            return self._current

    def _bind(self):
        """Reserve the writer for a feed before the first update to this slot."""
        with self._writers:
            if self._owner is not None or self._current.generation != 0:
                raise RuntimeError("feed requires a fresh slot")
            self._owner = object()
            return self._owner

    def apply(self, generation: int, mode: str, limit: int, prefix: str) -> Snapshot:
        """Use only on a standalone slot. A feed owns its own update path."""
        return self._replace(None, generation, mode, limit, prefix)

    def _replace(self, owner, generation, mode, limit, prefix, persist=None):
        if type(generation) is not int or not 1 <= generation <= 2147483647:
            raise ValueError("invalid generation")
        if type(mode) is not str or type(limit) is not int or type(prefix) is not str:
            raise ValueError("invalid field type")
        if mode == "off":
            if limit != 0 or prefix != "-":
                raise ValueError("invalid withdrawal")
        elif mode in ("observe", "enforce"):
            if not 1 <= limit <= 4096 or not re.fullmatch("[A-Za-z]{1,16}", prefix):
                raise ValueError("invalid rule")
        else:
            raise ValueError("invalid mode")
        with self._writers:
            if self._owner is not owner:
                raise RuntimeError("update the bound slot through its feed")
            if generation <= self._current.generation:
                raise ValueError("stale generation")
            updated = Snapshot(generation, mode, limit, prefix, self._current._on_decision)
            # Readers continue to run the old revision while the feed writes
            # its restart state. A failed write leaves the slot untouched.
            if persist is not None:
                persist()
            with self._lock:
                self._current = updated
            return updated

    def call(self, label: str, original: Callable[_P, _T], /,
             *args: _P.args, **kwargs: _P.kwargs) -> _T:
        return self.pin().call(label, original, *args, **kwargs)

    def acall(self, label: str, original: Callable[_P, Awaitable[_T]], /,
              *args: _P.args, **kwargs: _P.kwargs) -> Awaitable[_T]:
        # Pin at invocation, even if the caller schedules the coroutine later.
        return self.pin().acall(label, original, *args, **kwargs)
