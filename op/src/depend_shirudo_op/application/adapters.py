"""V2 data-only guard feeds managed by the existing operator.

Each optional health reporter has separate enrollment, trust and receipts.
The business binding stays unchanged. Feed storage, trust and
reports are separate from v1. No upload of executable code or key material.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time

from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import UpatchError
from depend_shirudo_spec.trust import MLDSAVerifier
from depend_shirudo_op.application.adapter_reports import Reports, MIN_CALLS, MIN_SECONDS
from depend_shirudo_op.domain.adapter_catalog import HEALTH, HEALTH_TARGET, RUNTIME, SERVICES
from depend_shirudo_op.infrastructure.adapter_lab import Lab

ENDPOINTS = {**RUNTIME, **HEALTH}


def _save(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def _binding(path):
    config = json.loads(path.read_bytes())
    fields = {"build_sha256", "target", "report_token_sha256"}
    if (type(config) is not dict or set(config) not in (fields, fields | {"format"})
            or config.get("format", adapter.FORMAT) not in (adapter.FORMAT, adapter.METHOD_FORMAT)
            or not all(type(v) is str for v in config.values())
            or not all(re.fullmatch("[a-f0-9]{64}", config[k]) for k in ("build_sha256", "report_token_sha256"))
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", config["target"])):
        raise ValueError("invalid service enrollment")
    return config


def _report_scope(scope):
    # Receipts bind the format through the exact payload digest.
    return {k: v for k, v in scope.items() if k != "format"}


class AdapterHub:
    def __init__(self, data):
        self.root = Path(data) / "adapter-v2"
        self.lab = Lab(self.root)
        self.reports = Reports(self.root / "reports")
        self._health_verified = {}
        self.lock = threading.RLock()

    def _scope(self, service):
        if service not in ENDPOINTS:
            raise ValueError("unknown service")
        binding = _binding(self.root / "enrollments" / (service + ".json"))
        binding.pop("report_token_sha256")
        if service in HEALTH and (binding["target"] != HEALTH_TARGET
                                  or binding.get("format") != adapter.METHOD_FORMAT):
            raise ValueError("invalid health binding")
        return dict(binding, service=service, runtime=ENDPOINTS[service])

    def authorized(self, service, header):
        if service not in ENDPOINTS or not header.startswith("Bearer "):
            return False
        token = header[7:]
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
            return False
        try:
            binding = _binding(self.root / "enrollments" / (service + ".json"))
        except (ValueError, OSError, RecursionError):
            return False
        return secrets.compare_digest(hashlib.sha256(token.encode("ascii")).hexdigest(),
                                      binding["report_token_sha256"])

    def _verify(self, raw, scope, floor=0):
        # Enroll public verification keys explicitly; never use v1 test doubles or private keys.
        service = scope["service"]
        if service in HEALTH:
            verifier = MLDSAVerifier.from_dir(self.root / "health-trusted")
            # A dashboard refresh may read all 17 feeds. Reuse only a byte-for-byte
            # verified envelope, with the same binding, root keys and revision floor.
            identity = (raw, tuple(sorted(scope.items())), tuple(sorted(verifier.keys.values())), floor)
            cached = self._health_verified.get(service)
            if cached and cached[0] == identity:
                return cached[1]
            value = adapter.verify_update(*adapter.decode_envelope(raw), verifier,
                                          previous_generation=floor, **scope)
            self._health_verified[service] = (identity, value)
            return value
        verifier = MLDSAVerifier.from_dir(self.root / "trusted")
        return adapter.verify_update(*adapter.decode_envelope(raw), verifier,
                                     previous_generation=floor, **scope)

    def _path(self, service):
        if service not in ENDPOINTS:
            raise ValueError("unknown service")
        return self.root / "feeds" / (service + ".json")

    def _current(self, scope):
        path = self._path(scope["service"])
        return self._verify(path.read_bytes(), scope) if path.exists() else None

    def read(self, service):
        """The verified envelope includes a guard or an enrolled method index."""
        with self.lock:
            path = self._path(service)
            if not path.is_file():
                return None
            raw = path.read_bytes()
            self._verify(raw, self._scope(service))
            return raw

    def accept(self, service, doc):
        with self.lock:
            scope = self._scope(service)
            if type(doc) is not dict or any(doc.get(k) != v for k, v in _report_scope(scope).items()):
                raise ValueError("unexpected service binding")
            active = self._current(scope)
            if active is None:
                if (doc.get("generation") != 0 or doc.get("mode") != "off"
                        or doc.get("payload_sha256") != "0"*64):
                    raise ValueError("no publication")
            elif (doc.get("generation"), doc.get("mode"), doc.get("payload_sha256")) != (
                    active.generation, active.mode, active.payload_sha256):
                raise ValueError("not the published revision")
            self.reports.accept(doc, time.time())

    def publish(self, service, raw):
        """Only signed observe/off envelopes can be released immediately.

        A separately signed enforce envelope for that exact observation can be
        queued. A fresh observation or withdrawal supersedes a pending approval.
        """
        with self.lock:
            scope = self._scope(service)
            previous = self._current(scope)
            floor = previous.generation if previous else 0
            update = self._verify(raw, scope, floor)
            if isinstance(update, adapter.VerifiedMethod) and update.mode == "observe":
                if update.previous != (previous.active if previous else 0):
                    raise ValueError("observation must retain the current method")
            path = self._path(service)
            pending = path.with_suffix(".pending")
            if update.mode == "enforce":
                if (not previous or previous.mode != "observe" or
                        update.payload_sha256 != previous.payload_sha256 or
                        update.generation != previous.generation + 1):
                    raise ValueError("enforcement must follow the observed revision")
                if not self.reports.ready(**_report_scope(scope), generation=floor,
                                          payload_sha256=update.payload_sha256, now=time.time()):
                    _save(pending, raw)
                    return "pending"
            _save(path, raw)
            pending.unlink(missing_ok=True)
            return "published"

    def advance(self):
        # Called by the operator's existing promotion loop, never starts a worker of its own.
        for service in ENDPOINTS:
            path = self._path(service).with_suffix(".pending")
            with self.lock:
                if not path.is_file():
                    continue
                try:
                    raw = path.read_bytes()
                    scope = self._scope(service)
                    previous = self._current(scope)
                    if previous is not None and self.reports.ready(
                            **_report_scope(scope), generation=previous.generation,
                            payload_sha256=previous.payload_sha256, now=time.time()):
                        proposal = self._verify(raw, scope, previous.generation)
                        if proposal.mode == "enforce":
                            self.publish(service, raw)
                except (OSError, ValueError, UpatchError, TypeError, KeyError, RecursionError):
                    # Re-check from disk on the next pass. Preserve the last good feed.
                    continue

    def _health(self, service, now):
        name = "health-" + service
        if not (self.root / "enrollments" / (name + ".json")).is_file():
            return None
        try:
            scope = self._scope(name)
            publication = self._current(scope)
            row = self.reports.summary(name, now)
            matches = bool(publication and row["online"] and not row["held"] and
                           all(row.get(k) == getattr(publication, k) for k in
                               ("runtime", "target", "build_sha256", "generation", "mode", "payload_sha256")))
            return dict(confirmed=matches, online=row["online"], mode=row["mode"], held=row["held"],
                        generation=row["generation"], calls=row["received_calls"],
                        active=publication.active if matches else None,
                        pending=self._path(name).with_suffix(".pending").exists())
        except (OSError, ValueError, TypeError, KeyError, RecursionError, UpatchError):
            return dict(confirmed=False, online=0, held=True)

    def view(self, targets, now, *, inventory=None):
        status, runtimes = self.lab.view()
        passed = {r["runtime"] for r in runtimes if r["verified"]}
        rows = []
        for service, label, language, runtime, role, stage in SERVICES:
            legacy = [t for t in targets if t["service"] == "otel-" + service and runtime == "cpython"]
            try:
                info = self.reports.summary(service, now)
            except (ValueError, OSError, KeyError, TypeError, RecursionError):
                info = dict(instances=0, online=0, installed=0, mode="off",
                            generation=None, held=True, calls=0, packages=[])
            if inventory is not None:
                for item in info.get("inventory", []):
                    inventory.append(dict(item, service="otel-" + service, language=language,
                                          runtime=runtime, role=role))
            # The legacy stream confirms liveness, never the result of a v2 deployment.
            instances = info["instances"] or len(legacy)
            online = info["online"] if info["instances"] else sum(t["online"] for t in legacy)
            active = None
            path = self._path(service)
            if path.exists():
                try:
                    active = self._current(self._scope(service))
                except (ValueError, OSError, UpatchError, TypeError, KeyError, RecursionError):
                    info["held"] = True
            confirmed = bool(active and online and info["installed"] == online
                             and info["generation"] == active.generation and info["mode"] == active.mode
                             and all(info.get(k) == getattr(active, k) for k in
                                     ("runtime", "build_sha256", "target", "payload_sha256"))
                             and not info["held"])
            rows.append(dict(service=service, label=label, language=language, runtime=runtime,
                             health_method=self._health(service, now),
                             method_variant=active.active if isinstance(active, adapter.VerifiedMethod) else None,
                             method_candidate=active.variant if isinstance(active, adapter.VerifiedMethod) and active.mode == "observe" else None,
                             role=role, stage=stage, online=online, instances=instances,
                             verified=runtime in passed, mode=info["mode"], generation=info["generation"],
                             installed=info["installed"], live_verified=confirmed, held=info["held"],
                             desired_generation=active.generation if active else None,
                             pending=path.with_suffix(".pending").exists(), calls=info["calls"],
                             inventory_only=bool(info.get("inventory")),
                             package_count=len(info["packages"])))
        return dict(services=rows, runtimes=runtimes, lab=status,
                    minimum_calls=MIN_CALLS, minimum_seconds=MIN_SECONDS)

