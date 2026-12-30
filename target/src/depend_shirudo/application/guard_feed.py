"""Verify a local v2 envelope before installing it in a Python guard or method slot.

The embedding process provisions the verifier and target identity independently.
refresh() reads one complete file chosen by the local process. It never polls
in the background. A private, persistent per-slot directory retains the last
accepted envelope across restarts, including an explicit withdrawal.
"""

from functools import partial
import os
from pathlib import Path
import stat
import tempfile
from threading import Lock

from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TreeError, TrustError
from depend_shirudo_spec.trust import UnsignedVerifier

from depend_shirudo.domain.guard_slot import GuardSlot
from depend_shirudo.domain.method_slot import MethodSlot
from depend_shirudo.application.method_port import NativeMethodPort


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise TreeError("feed requires a regular file", "invalid_adapter_update")
        return f.read(adapter.MAX_ENVELOPE_BYTES + 1)


def _save(path, expected, envelope):
    """Replace one checkpoint atomically. Refuse competing or stale writers."""
    import fcntl

    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if _read(path) != expected:
            raise TreeError("guard state changed, reload required", "adapter_state_changed")
        temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        try:
            with temp:
                temp.write(envelope)
                temp.flush()
                os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


class GuardFeed:
    """A single verified update path. Bind a fresh slot before exposing it."""

    def __init__(self, slot: GuardSlot | MethodSlot | NativeMethodPort, verifier, *, service: str, build_sha256: str,
                 target: str, runtime: str = "cpython", state_dir=None, on_method_event=None):
        self._native = isinstance(slot, NativeMethodPort)
        if runtime != (slot.runtime if self._native else "cpython"):
            raise ValueError("slot runtime mismatch")
        if isinstance(verifier, UnsignedVerifier) or not callable(getattr(verifier, "verify", None)):
            raise TrustError("a trusted signature verifier is required")
        self._scope = dict(service=service, runtime=runtime, build_sha256=build_sha256, target=target)
        self._verifier = verifier
        self._slot = slot
        self._lock = Lock()
        self._last = self._current = None
        self._state = None
        method = isinstance(slot, MethodSlot)
        if method or self._native:
            self._scope["format"] = adapter.METHOD_FORMAT
        if self._native:
            slot.bind()
        else:
            self._owner = slot._bind(on_method_event) if method else slot._bind()
        if state_dir is not None:
            directory = Path(state_dir)
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._state = directory / ("method-m1.json" if method or self._native else "guard-r1.json")
            stored = _read(self._state)
            if stored is not None:
                self._accept(stored, restore=True)

    def _accept(self, envelope, *, restore=False):
        document, signature, payload = adapter.decode_envelope(envelope)
        floor = self._current.generation if self._current else 0
        update = adapter.verify_update(document, signature, payload, self._verifier,
                                       previous_generation=floor, **self._scope)
        save = None
        if not restore and self._state is not None:
            save = partial(_save, self._state, self._last, envelope)
        if self._native:
            self._slot._accept(update, save)
        elif isinstance(update, adapter.VerifiedMethod):
            self._slot._replace(self._owner, update.generation, update.mode, update.variant,
                                previous=update.previous, persist=save)
        else:
            self._slot._replace(self._owner, update.generation, update.mode, update.limit,
                                update.prefix, persist=save)
        self._last = envelope
        self._current = update
        return update

    def current(self):
        with self._lock:
            return self._current

    def receive(self, envelope: bytes):
        """Repeated fetches of the identical publication are idempotent."""
        with self._lock:
            if envelope == self._last and self._last is not None:
                return None
            return self._accept(envelope)

    def apply(self, envelope: bytes) -> adapter.VerifiedUpdate | adapter.VerifiedMethod:
        """Explicit updates must advance generation. Errors leave the active slot alone."""
        with self._lock:
            return self._accept(envelope)

    def refresh(self, path) -> adapter.VerifiedUpdate | adapter.VerifiedMethod | None:
        """Read an envelope file once. No file or identical bytes mean no change."""
        with self._lock:
            envelope = _read(path)
            if envelope is None or envelope == self._last:
                return None
            return self._accept(envelope)
