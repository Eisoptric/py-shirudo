"""Typed local boundary for a host embedding a non-Python method slot.

The service supplies the two local callbacks at composition. No executable,
method name, address, transport or path can arrive in a published selector.
"""

from dataclasses import dataclass
from threading import Lock

from depend_shirudo_spec.adapter import RUNTIMES, VerifiedMethod
from depend_shirudo_spec.errors import TreeError


@dataclass(frozen=True, slots=True)
class MethodReceipt:
    generation: int = 0
    mode: str = "off"
    variant: int = 0
    active: int = 0
    calls: int = 0
    would_block: int = 0
    faults: int = 0


class NativeMethodPort:
    """One trusted native slot and its per-generation counters.

    install(update) must commit the verified selector atomically in the host.
    snapshot() must independently read the installed state. The app supplies
    observation evidence and uses a new client on each native process boot.
    """

    def __init__(self, runtime, install, snapshot):
        if runtime not in RUNTIMES or not callable(install) or not callable(snapshot):
            raise ValueError("invalid method port")
        self.runtime = runtime
        self._install = install
        self._snapshot = snapshot
        self._bound = False
        self._lock = Lock()

    def bind(self):
        with self._lock:
            if self._bound:
                raise ValueError("method port already bound")
            self._bound = True

    def _read(self):
        row = self._snapshot()
        if (type(row) is not MethodReceipt or type(row.mode) is not str
                or any(type(n) is not int or not 0 <= n < 2**53 for n in
                       (row.generation, row.variant, row.active, row.calls, row.would_block, row.faults))
                or max(row.would_block, row.faults) > row.calls):
            raise TreeError("invalid method receipt")
        return row

    def receipt(self, update):
        row = self._read()
        expected = update if update is not None else MethodReceipt()
        if (row.generation, row.mode, row.variant, row.active) != (
                expected.generation, expected.mode, expected.variant, expected.active):
            raise TreeError("method receipt differs from the verified publication")
        return row

    def _accept(self, update: VerifiedMethod, save):
        current = self._read()
        if current.generation > update.generation:
            raise TreeError("stale method selector", "tree_rollback")
        if current.generation < update.generation:
            self._install(update)
        self.receipt(update)
        # If durable storage failed, retry the checkpoint without reapplying
        # the same generation. No receipt goes to the Operator before commit.
        if save is not None:
            save()
