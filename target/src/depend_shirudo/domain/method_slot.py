"""An application-owned leaf method. Only local implementations can be selected."""

from dataclasses import dataclass
from functools import update_wrapper
from inspect import iscoroutinefunction, signature
from threading import Lock
from types import MethodType
from typing import Callable

from depend_shirudo.domain.guard_slot import Decision


@dataclass(frozen=True)
class MethodRevision:
    generation: int
    mode: str
    variant: int
    active: int
    implementation: Callable


class MethodSlot:
    """Install once in the class body. Already bound methods follow updates."""

    def __init__(self, original, *variants, observe=None):
        self._functions = (original, *variants)
        self._async = iscoroutinefunction(original)
        if len(variants) > 65535 or any(signature(f) != signature(original)
                                        or iscoroutinefunction(f) != self._async for f in variants):
            raise ValueError("incompatible method table")
        if observe is not None and (not callable(observe) or iscoroutinefunction(observe)):
            raise ValueError("expected a synchronous observation predicate")
        self._observe = observe
        self._note = None
        self._current = MethodRevision(0, "off", 0, 0, original)
        self._lock = Lock()
        self._writers = Lock()
        self._owner = None
        update_wrapper(self, original, updated=())

    def __get__(self, instance, owner=None):
        return self if instance is None else MethodType(self, instance)

    def __call__(self, *args, **kwargs):
        revision = self.pin()
        if self._note is None:
            return revision.implementation(*args, **kwargs)
        if self._async:
            return self._awaited(revision, args, kwargs)
        decision = self._check(revision, args, kwargs)
        try:
            result = revision.implementation(*args, **kwargs)
        except BaseException:
            self._report(revision, "fault")
            raise
        self._report(revision, decision)
        return result

    async def _awaited(self, revision, args, kwargs):
        decision = self._check(revision, args, kwargs)
        try:
            result = await revision.implementation(*args, **kwargs)
        except BaseException:
            self._report(revision, "fault")
            raise
        self._report(revision, decision)
        return result

    def _check(self, revision, args, kwargs):
        if revision.mode != "observe":
            return "pass"
        # Never run the replacement for its side effects in observation mode.
        # Without a service-supplied compatibility check this cannot promote.
        if self._observe is None:
            return "fault"
        try:
            ok = self._observe(revision.variant, *args, **kwargs)
            return "pass" if ok is True else "would_block" if ok is False else "fault"
        except Exception:
            return "fault"

    def _report(self, revision, decision):
        try:
            self._note(Decision(revision.generation, revision.mode, decision))
        except Exception:
            pass

    def pin(self):
        with self._lock:
            return self._current

    def _bind(self, note=None):
        with self._writers:
            if self._owner is not None or self._current.generation:
                raise ValueError("method feed needs a fresh slot")
            self._note = note
            self._owner = object()
            return self._owner

    def apply(self, generation, mode, variant, previous=None):
        """Local host only. A feed-owned slot rejects direct updates."""
        return self._replace(None, generation, mode, variant, previous)

    def _replace(self, owner, generation, mode, variant, previous=None, persist=None):
        if (type(generation) is not int or not 1 <= generation <= 2147483647
                or type(variant) is not int or not 0 <= variant < len(self._functions)
                or (previous is not None and
                    (type(previous) is not int or not 0 <= previous < len(self._functions)))
                or type(mode) is not str or mode not in ("observe", "enforce", "off")
                or (mode == "off") != (variant == 0)):
            raise ValueError("invalid method revision")
        with self._writers:
            if self._owner is not owner or generation <= self._current.generation:
                raise ValueError("wrong owner or stale revision")
            fallback = self._current.active if previous is None else previous
            active = fallback if mode == "observe" else variant
            revision = MethodRevision(generation, mode, variant, active, self._functions[active])
            if persist:
                persist()
            with self._lock:
                self._current = revision
            return revision
