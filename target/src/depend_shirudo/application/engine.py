"""Reconcile the loaded upatches with what the tree says should be loaded."""

import hashlib
import os
import random
import sys
import threading

from depend_shirudo_spec import tree as tree_mod, versions
from depend_shirudo.errors import Pending, SwapError, TreeError, UpatchError
from depend_shirudo.infrastructure import swap, telemetry
from depend_shirudo.domain.breaker import Breaker
from depend_shirudo.infrastructure.resolve import resolve


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _selector_mismatch(selector):
    """Return a reason string when this process is not selected, else None."""
    spec = selector.get("python")
    if spec and not versions.matches(sys.version_info[:3], spec):
        return f"python {'.'.join(map(str, sys.version_info[:3]))} not in '{spec}'"
    dist = selector.get("dist")
    if dist:
        from importlib import metadata

        try:
            have = metadata.version(dist)
        except metadata.PackageNotFoundError:
            return f"distribution '{dist}' is not installed"
        spec = selector.get("specifier")
        if spec and not versions.matches(have, spec):
            return f"{dist} {have} not in '{spec}'"
    return None


class Engine:
    def __init__(self, source, verifier, *, threshold=3, window=60.0, emit=telemetry.emit,
                 epochs=None):
        self.source = source
        self.verifier = verifier
        self.threshold = threshold
        self.window = window
        self.emit = emit
        self.epochs = epochs     # an EpochFile: the last key list, over restarts
        self._new_signers = False
        self.tree = None
        self.applied = {}        # id -> swap.Installed
        self.chain = "0" * 64    # folded record of every load and unload
        self._tree_digest = None
        self._settled = {}       # (id, payload) -> category: refused, skipped or tripped
        self._waiting = {}       # (id, payload) -> category: held until it can be loaded
        self._tripped = {}       # (id, payload) -> its calls and faults when it was taken out
        self._noted = set()      # (id, payload, category) already reported
        self._lock = threading.RLock()
        self._thread = None
        self._stop = threading.Event()
        self._interval = None
        self.reporters = []      # objects with write(): tell someone what this process runs
        # A promotion can reuse both the ID and the payload. Keep its actual
        # refusals separate from observations, including calls still in flight.
        self.hits = {}           # (id, payload, mode) -> count
        self.faults = {}         # same key, only failures inside the guard

    # -- state ------------------------------------------------------------

    def _fold(self, kind, upatch_id, payload):
        event = _sha256(f"depend-shirudo-{kind}\0{upatch_id}\0{payload}".encode())
        self.chain = _sha256(bytes.fromhex(self.chain) + bytes.fromhex(event))

    def _note_once(self, event, upatch_id, payload, category, **fields):
        key = (upatch_id, payload, category)
        if key not in self._noted:
            self._noted.add(key)
            self.emit(event, id=upatch_id, payload_sha256=payload, category=category, **fields)

    def status(self):
        with self._lock:
            return {
                "tree_id": self.tree.tree_id if self.tree else None,
                "generation": self.tree.generation if self.tree else None,
                "verifier": getattr(self.verifier, "name", type(self.verifier).__name__),
                "loaded": [
                    {"id": i.upatch_id, "target": i.target, "payload_sha256": i.payload_sha256,
                     "mode": i.mode, "hits": self.hits.get((i.upatch_id, i.payload_sha256, i.mode), 0),
                     "hits_by_mode": True, "calls": i.handle.calls,
                     "faults": self.faults.get((i.upatch_id, i.payload_sha256, i.mode), 0)}
                    for i in self.applied.values()
                ],
                "not_loaded": [
                    {"id": k[0], "payload_sha256": k[1], "category": v, **self._tripped.get(k, {})}
                    for k, v in list(self._settled.items()) + list(self._waiting.items())
                ],
                "chain": self.chain,
            }

    # -- tree intake ------------------------------------------------------

    def _take_keys(self):
        """A newer key list, if there is one. What is loaded stays loaded:
        the tree is only asked for again, signed by a key that counts now."""
        document, signature = self.source.read_keys()
        if document is None or self.verifier.take_keys(document, signature) is None:
            return
        self._tree_digest = None
        self._new_signers = True
        self.emit("keys_accepted", epoch=self.verifier.epoch,
                  signers=sorted(fp[:16] for fp in self.verifier.signers))
        if self.epochs is not None:
            self.epochs.write(self.verifier.epoch)

    def _take_tree(self):
        document, signature = self.source.read_tree()
        if document is None:
            # A missing tree is withholding, not an instruction to unload.
            return
        digest = _sha256(document)
        if digest == self._tree_digest:
            return
        signer = self.verifier.verify(document, signature)
        new = tree_mod.parse(document)
        # After a change of keys the numbers start over: a key that is refused now
        # may have signed any generation.
        if self.tree is not None and not self._new_signers:
            if new.tree_id != self.tree.tree_id:
                raise TreeError(f"tree_id changed from '{self.tree.tree_id}' to '{new.tree_id}'")
            if new.generation < self.tree.generation:
                raise TreeError(
                    f"generation went back from {self.tree.generation} to {new.generation}",
                    "tree_rollback",
                )
            if new.generation == self.tree.generation:
                raise TreeError(
                    f"two different documents claim generation {new.generation}",
                    "tree_equivocation",
                )
        self._new_signers = False
        self.tree = new
        self._tree_digest = digest
        self.emit("tree_accepted", tree_id=new.tree_id, generation=new.generation,
                  tree_sha256=digest, signer=signer)

    # -- load / unload ----------------------------------------------------

    def _unload(self, installed, reason):
        clean = installed.revert()
        del self.applied[installed.upatch_id]
        self._fold("unload", installed.upatch_id, installed.payload_sha256)
        self.emit("upatch_unloaded", id=installed.upatch_id,
                  payload_sha256=installed.payload_sha256, target=installed.target,
                  reason=reason, restored=clean, chain=self.chain)

    def _trip(self, installed, exc):
        # Called on an application thread from inside a failing request.
        installed.tripped = True
        installed.revert()
        with self._lock:
            if self.applied.get(installed.upatch_id) is installed:
                key = (installed.upatch_id, installed.payload_sha256)
                self._settled[key] = "breaker_tripped"
                self._tripped[key] = {"mode": installed.mode, "calls": installed.handle.calls,
                                      "faults": self.faults.get((*key, installed.mode), 0)}
                self._unload(installed, f"breaker tripped: {type(exc).__name__}: {exc}")

    def _load(self, op):
        mismatch = _selector_mismatch(op.selector)
        if mismatch:
            raise UpatchError(mismatch, "not_selected")
        func = resolve(op.target)
        for other in self.applied.values():
            if other.func is func:
                # Stacking two upatches on one function would make their
                # unloads order-dependent. Wait until the other one is gone.
                raise Pending(f"target is already patched by '{other.upatch_id}'", "target_busy")

        payload = self.source.read_blob(op.payload_sha256)
        if _sha256(payload) != op.payload_sha256:
            raise TreeError("payload does not match the digest the tree pins", "payload_mismatch")
        if op.source_sha256:
            path = func.__code__.co_filename
            try:
                with open(path, "rb") as f:
                    have = _sha256(f.read())
            except OSError as e:
                raise SwapError(f"cannot read the target's source file: {e}", "source_unreadable") from None
            if have != op.source_sha256:
                raise SwapError(
                    f"{os.path.basename(path)} is not the file this upatch was written for",
                    "source_mismatch",
                )

        holder = []
        installed = swap.install(
            op.id, op.payload_sha256, payload, func, target=op.target,
            breaker=Breaker(self.threshold, self.window),
            on_block=lambda exc: self._blocked(op, exc),
            on_trip=lambda exc: self._trip(holder[0], exc),
            on_fault=lambda exc: self._faulted(op, exc),
            observe=op.mode == "observe",
        )
        holder.append(installed)
        key = (op.id, op.payload_sha256, op.mode)
        self.hits[key] = self.faults[key] = 0
        self.applied[op.id] = installed
        self._fold("load", op.id, op.payload_sha256)
        self.emit("upatch_loaded", id=op.id, payload_sha256=op.payload_sha256,
                  target=op.target, fixes=op.fixes, mode=op.mode,
                  generation=self.tree.generation, chain=self.chain)

    def _blocked(self, op, exc):
        key = (op.id, op.payload_sha256, op.mode)
        with self._lock:
            self.hits[key] = self.hits.get(key, 0) + 1
        self.emit("upatch_would_block" if op.mode == "observe" else "upatch_blocked",
                  id=op.id, target=op.target, reason=str(exc))

    def _faulted(self, op, exc):
        key = (op.id, op.payload_sha256, op.mode)
        with self._lock:
            self.faults[key] = self.faults.get(key, 0) + 1
        # Type only: the message may quote the input.
        self._note_once("upatch_fault", op.id, op.payload_sha256, type(exc).__name__,
                        target=op.target, mode=op.mode)

    def reconcile(self):
        """One pass: take a newer tree if there is one, then unload and load
        until the process matches it. Never raises."""
        with self._lock:
            if hasattr(self.verifier, "take_keys"):
                try:
                    self._take_keys()
                except UpatchError as e:
                    self._note_once("keys_refused", "keys.json", "-", e.category, detail=str(e))
                except Exception as e:
                    self._note_once("keys_refused", "keys.json", "-", "source_error",
                                    detail=f"{type(e).__name__}: {e}")
            try:
                self._take_tree()
            except UpatchError as e:
                self._note_once("tree_refused", "-", self._tree_digest or "-", e.category,
                                detail=str(e))
            except Exception as e:
                self._note_once("tree_refused", "-", "-", "source_error",
                                detail=f"{type(e).__name__}: {e}")
            for installed in self.applied.values():
                installed.handle.breaker.sample(installed.handle.calls)
            if self.tree is None:
                return self.status()

            want = self.tree.desired()
            for installed in list(self.applied.values()):
                op = want.get(installed.upatch_id)
                if op is None:
                    self._unload(installed, "deleted by the tree")
                elif op.payload_sha256 != installed.payload_sha256:
                    self._unload(installed, "replaced by a newer payload")
                elif op.mode != installed.mode:
                    self._unload(installed, f"mode changed to {op.mode}")

            self._waiting = {key: category for key, category in self._waiting.items()
                             if key[0] in want and want[key[0]].payload_sha256 == key[1]}
            for upatch_id, op in want.items():
                key = (upatch_id, op.payload_sha256)
                if upatch_id in self.applied or key in self._settled:
                    continue
                try:
                    self._load(op)
                    self._waiting.pop(key, None)
                except Pending as e:
                    self._waiting[key] = e.category
                    self._note_once("upatch_pending", upatch_id, op.payload_sha256,
                                    e.category, detail=str(e))
                except UpatchError as e:
                    self._settled[key] = e.category
                    self._note_once("upatch_refused", upatch_id, op.payload_sha256,
                                    e.category, detail=str(e))
                except Exception as e:
                    self._settled[key] = "internal_error"
                    self._note_once("upatch_refused", upatch_id, op.payload_sha256,
                                    "internal_error", detail=f"{type(e).__name__}: {e}")
            return self.status()

    # -- background pass --------------------------------------------------

    def _run(self):
        while True:
            try:
                self.reconcile()
            except Exception as e:  # reconcile should not raise; never kill the thread
                self.emit("engine_error", category="reconcile_failed", detail=f"{type(e).__name__}: {e}")
            for reporter in self.reporters:
                try:
                    reporter.write()
                except Exception as e:
                    # An operator that is down must not disturb the application, and
                    # must not fill its log either: say so once per kind of failure.
                    self._note_once("report_failed", "-", type(reporter).__name__,
                                    type(e).__name__, detail=str(e)[:200])
            # Jitter so a fleet of workers does not read in step.
            if self._stop.wait(self._interval * random.uniform(0.8, 1.2)):
                return

    def start(self, interval=5.0):
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="depend-shirudo", daemon=True)
        self._thread.start()
        if hasattr(os, "register_at_fork") and not getattr(self, "_fork_hooked", False):
            # Threads do not survive fork(): a pre-fork server's workers
            # would otherwise never reconcile again.
            os.register_at_fork(after_in_child=self._after_fork)
            self._fork_hooked = True

    def _after_fork(self):
        self._lock = threading.RLock()
        if self._interval is not None and not self._stop.is_set():
            self.start(self._interval)

    def stop(self):
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=5)
