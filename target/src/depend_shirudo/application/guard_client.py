"""Cooperative HTTP synchronization for an explicitly registered Python target.

Call sync() from a service's periodic task. Request threads only touch a local
slot. No process, network or signing activity at import time.
"""

from __future__ import annotations

from copy import deepcopy
import json
import re
import secrets
import threading
import urllib.error
import urllib.request

from depend_shirudo_spec import adapter, transport
from depend_shirudo_spec.errors import TreeError
from depend_shirudo.application.guard_feed import GuardFeed
from depend_shirudo.application.method_port import NativeMethodPort
from depend_shirudo.domain.guard_slot import GuardSlot
from depend_shirudo.domain.method_slot import MethodSlot


class GuardClient:
    """One service, instance and binding. Unclassified traffic defaults to synthetic."""

    def __init__(self, *, endpoint, token, service, instance, target, build_sha256, verifier,
                 state_dir, packages=(), synthetic=True, method_slot=None):
        if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}", service)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", instance)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", target)
                or not re.fullmatch(r"[a-f0-9]{64}", build_sha256)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)
                or type(synthetic) is not bool or not state_dir):
            raise ValueError("expected an enrolled service, a private checkpoint and a report token")
        self._url = transport.endpoint(endpoint)
        self._token = token
        self._sync_lock = threading.Lock()
        self._counts_lock = threading.Lock()
        self._seq = 0
        self.reconciled_reports = 0
        runtime = method_slot.runtime if isinstance(method_slot, NativeMethodPort) else "cpython"
        self._identity = dict(service=service, runtime=runtime, target=target, build_sha256=build_sha256,
                              instance=instance, boot_id=secrets.token_hex(16), synthetic=synthetic, schema=2)
        self._packages = [{k: p[k] for k in ("ecosystem", "name", "version")} for p in packages]
        self._counts = {}
        if method_slot is not None and not isinstance(method_slot, (MethodSlot, NativeMethodPort)):
            raise ValueError("expected an application-owned method slot")
        self.slot = method_slot if method_slot is not None else GuardSlot(self._note)
        self._feed = GuardFeed(self.slot, verifier, service=service, target=target, runtime=runtime,
                               build_sha256=build_sha256, state_dir=state_dir, on_method_event=self._note)

    def _note(self, event):
        with self._counts_lock:
            row = self._counts.setdefault(event.generation, [0, 0, 0])
            row[0] += 1
            if event.decision == "would_block":
                row[1] += 1
            if event.decision == "fault":
                row[2] += 1

    def _report(self):
        active = self._feed.current()
        generation = active.generation if active else 0
        self._seq += 1
        with self._counts_lock:
            values = self._counts.get(generation, [0, 0, 0])
            calls, hits, faults = values
            self._counts = {generation: values}
        if isinstance(self.slot, NativeMethodPort):
            installed = self.slot.receipt(active)
            calls, hits, faults = installed.calls, installed.would_block, installed.faults
        return dict(self._identity, seq=self._seq, generation=generation,
                    mode=active.mode if active else "off",
                    payload_sha256=active.payload_sha256 if active else "0"*64,
                    calls=calls, would_block=hits, faults=faults, packages=deepcopy(self._packages))

    def _refresh(self, auth, timeout):
        service = self._identity["service"]
        request = urllib.request.Request(self._url + "/v2/feeds/" + service + "/manifest", headers=auth)
        try:
            with transport.send(request, timeout=timeout) as response:
                envelope = response.read(adapter.MAX_ENVELOPE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code != 404 or self._feed.current() is not None:
                raise
            return None
        if len(envelope) > adapter.MAX_ENVELOPE_BYTES:
            raise TreeError("oversized publication")
        return self._feed.receive(envelope)

    def _send_receipt(self, auth, timeout):
        doc = self._report()
        request = urllib.request.Request(self._url + "/v2/reports", data=json.dumps(doc).encode(),
                                         headers={**auth, "Content-Type": "application/json"})
        try:
            with transport.send(request, timeout=timeout) as response:
                if response.status != 200 or json.loads(response.read(1024)).get("ok") is not True:
                    raise ValueError("report not acknowledged")
        except urllib.error.HTTPError as exc:
            exc.close()
            raise
        return doc["generation"]

    def sync(self, timeout=5):
        """A publication can advance between GET and POST. Never resend stale counters."""
        with self._sync_lock:
            auth = {"Authorization": "Bearer " + self._token, "X-Depend-Service": self._identity["service"]}
            self._refresh(auth, timeout)
            try:
                return self._send_receipt(auth, timeout)
            except urllib.error.HTTPError as exc:
                # A 400 can also mean invalid data. Only a strictly newer,
                # verified and locally committed publication allows one retry.
                if exc.code != 400 or self._refresh(auth, timeout) is None:
                    raise
            generation = self._send_receipt(auth, timeout)
            self.reconciled_reports += 1
            return generation
