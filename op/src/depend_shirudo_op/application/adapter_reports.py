"""Per-service v2 inventory and durable observation evidence.

The receiver authenticates the service and its target binding before calling
accept(). Times are the Operator's receipt times. Only one Operator owns a
data directory. Every change replaces one whole service file, so the replay
floor, real call count and hold cannot be committed separately.
"""

import json
import math
import os
from pathlib import Path
import re
import tempfile
import threading

from depend_shirudo_spec.adapter import MAX_GENERATION, RUNTIMES
from depend_shirudo_op.infrastructure.reports import ONLINE_WITHIN

MIN_CALLS = 300
MIN_SECONDS = 900
_FIELDS = frozenset((
    "schema", "service", "runtime", "build_sha256", "target", "instance", "boot_id",
    "seq", "generation", "mode", "payload_sha256", "calls", "would_block", "faults",
    "synthetic", "packages",
))
_COUNTERS = ("calls", "would_block", "faults")
_SERVICE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _check(condition):
    if not condition:
        raise ValueError("invalid adapter report")


def _match(pattern, value):
    _check(type(value) is str and pattern.fullmatch(value))


def _time(now):
    _check(type(now) in (int, float) and 0 <= now < 2**53 and math.isfinite(now))


def _package_id(package):
    _check(type(package) is dict and package.keys() == {"ecosystem", "name", "version"})
    result = package["ecosystem"], package["name"], package["version"]
    for s, size in zip(result, (32, 512, 256)):
        _check(type(s) is str and 0 < len(s) <= size and s.isprintable() and s.strip() == s)
    return result


def _validate(doc):
    _check(type(doc) is dict and doc.keys() == _FIELDS)
    _check(type(doc["schema"]) is int and doc["schema"] == 2)
    _match(_SERVICE, doc["service"])
    _check(type(doc["runtime"]) is str and doc["runtime"] in RUNTIMES)
    for field in ("target", "instance", "boot_id"):
        _match(_ID, doc[field])
    for field in ("build_sha256", "payload_sha256"):
        _match(_DIGEST, doc[field])
    _check(type(doc["synthetic"]) is bool)
    for field in (*_COUNTERS, "seq", "generation"):
        _check(type(doc[field]) is int and 0 <= doc[field] < 2**53)
    _check(doc["generation"] <= MAX_GENERATION)
    _check(doc["mode"] in ("off", "observe", "enforce"))
    _check(doc["mode"] == "off" or doc["generation"] > 0)
    packages = doc["packages"]
    _check(type(packages) is list and len(packages) <= 4096)
    for item in packages:
        _package_id(item)


def _scope(row):
    # All fields exclude "/" and each file belongs to a single service.
    return "/".join((row["runtime"], row["build_sha256"], row["target"]))


def _online(row, now):
    return 0 <= now - row["seen"] < ONLINE_WITHIN


def _save(path, ledger):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as f:
        temporary = Path(f.name)
        try:
            json.dump(ledger, f, allow_nan=False, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class Reports:
    """Read, update and query one Operator's adapter report directory."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self._lock = threading.Lock()

    def _file(self, service):
        _match(_SERVICE, service)
        return self.folder / ("v2-" + service + ".json")

    def _load(self, service):
        try:
            with self._file(service).open(encoding="utf-8") as f:
                ledger = json.load(f)
        except FileNotFoundError:
            return {"schema": 2, "slots": {}, "groups": {}}
        if not isinstance(ledger, dict) or ledger.get("schema") != 2:
            raise ValueError("unknown adapter ledger schema")
        for k in ("slots", "groups"):
            if type(ledger.get(k)) is not dict or any(type(v) is not dict for v in ledger[k].values()):
                raise ValueError("invalid adapter ledger records")
        return ledger

    def accept(self, doc: dict, now: float) -> None:
        """Record a strictly newer process report. Rejected input changes nothing."""
        _validate(doc)
        _time(now)
        service = doc["service"]
        with self._lock:
            ledger = self._load(service)
            self._update(ledger, doc, now)
            _save(self._file(service), ledger)

    @staticmethod
    def _update(ledger, doc, now):
        slots = ledger["slots"]
        # Synthetic processes have their own lane. Their sequence counters and
        # heartbeats cannot reset, extend or complete an actual observation.
        key = "/".join((doc["runtime"], doc["target"], doc["instance"]))
        real_key, test_key = "real/" + key, "test/" + key
        slot, other = (test_key, real_key) if doc["synthetic"] else (real_key, test_key)
        previous = slots.get(slot)
        for candidate in (previous, slots.get(other)):
            if candidate:
                _check(doc["boot_id"] not in candidate["retired"])
        if other in slots:
            _check(doc["boot_id"] != slots[other]["boot_id"])

        retired = []
        same_boot = False
        if previous:
            _check(now >= previous["seen"])
            retired = previous["retired"]
            same_boot = doc["boot_id"] == previous["boot_id"]
            if same_boot:
                _check(previous["build_sha256"] == doc["build_sha256"])
                _check(doc["seq"] > previous["seq"])
                if doc["generation"] == previous["generation"]:
                    _check(all(doc[k] >= previous[k] for k in _COUNTERS))
            else:
                retired.append(previous["boot_id"])

        scope = _scope(doc)
        group_key = ("test/" if doc["synthetic"] else "real/") + scope
        groups = ledger["groups"]
        group = groups.get(group_key)
        generation = doc["generation"]
        if group and generation < group["generation"]:
            raise ValueError("stale adapter generation")
        if not group or generation > group["generation"]:
            group = groups[group_key] = {
                "generation": generation, "payload_sha256": doc["payload_sha256"],
                "mode": doc["mode"], "since": now, "calls": 0, "held": False,
            }
        else:
            _check(all(doc[k] == group[k] for k in ("mode", "payload_sha256")))

        if not doc["synthetic"] and doc["mode"] == "observe":
            continuing = any(
                not r["synthetic"] and _scope(r) == scope and r["generation"] == generation
                and _online(r, now) and (k != slot or same_boot)
                for k, r in slots.items()
            )
            if not continuing:
                group.update(since=now, calls=0)
            if same_boot and previous["generation"] == generation:
                # A reconnect after a complete outage establishes a new
                # baseline. Calls during that gap have no fresh evidence.
                if continuing and previous["seen"] >= group["since"]:
                    group["calls"] += doc["calls"] - previous["calls"]
            else:
                group["calls"] += doc["calls"]
        if not doc["synthetic"] and (doc["faults"] or
                                    (doc["mode"] == "observe" and doc["would_block"])):
            group["held"] = True
        slots[slot] = dict(doc, seen=now, retired=retired)

    def ready(self, service: str, runtime: str, build_sha256: str, target: str,
              generation: int, payload_sha256: str, now: float) -> bool:
        """Whether this exact observation satisfies both promotion conditions."""
        _time(now)
        _match(_DIGEST, build_sha256)
        _match(_DIGEST, payload_sha256)
        _match(_ID, target)
        _check(type(runtime) is str and runtime in RUNTIMES and type(generation) is int)
        scope = "/".join((runtime, build_sha256, target))
        with self._lock:
            ledger = self._load(service)
        group = ledger["groups"].get("real/" + scope)
        if not group or group["held"] or group["mode"] != "observe":
            return False
        if group["payload_sha256"] != payload_sha256 or group["generation"] != generation:
            return False
        if group["calls"] < MIN_CALLS or now - group["since"] < MIN_SECONDS:
            return False
        # A lagging online replica in this rollout prevents promotion.
        live = [r for r in ledger["slots"].values()
                if not r["synthetic"] and _scope(r) == scope and _online(r, now)]
        return bool(live) and all(r["generation"] == generation for r in live)

    def summary(self, service: str, now: float) -> dict:
        """Inventory uses ecosystem + name + version. Only live real reports count."""
        _time(now)
        with self._lock:
            ledger = self._load(service)
        rows = [r for r in ledger["slots"].values() if not r["synthetic"]]
        live = [r for r in rows if _online(r, now)]
        versions = {_package_id(p): p for r in live for p in r["packages"]}
        modes = {r["mode"] for r in live}
        groups = [ledger["groups"][k] for k in {"real/" + _scope(r) for r in live}]

        def common(field):
            values = {r[field] for r in live}
            return next(iter(values)) if len(values) == 1 else None

        def count(records):
            return len({(r["instance"], r["boot_id"]) for r in records})

        # Presentation only. A container inventory is never guard observation evidence.
        inventory = [dict(instance=r["instance"], seen=r["seen"], online=_online(r, now),
                          packages=r["packages"] if _online(r, now) else [],
                          origin=r["target"].rsplit(".", 1)[-1],
                          version=r["target"][len("inventory.otel."):].rsplit(".", 1)[0])
                     for r in rows if r["target"].startswith("inventory.otel.")
                     and r["generation"] == 0 and r["mode"] == "off"]
        return dict(inventory=inventory, instances=count(rows), online=count(live),
                    received_calls=sum(r["calls"] for r in live),
                    installed=count(r for r in live if r["mode"] != "off"),
                    mode="mixed" if len(modes) > 1 else next(iter(modes), "off"),
                    runtime=common("runtime"), target=common("target"),
                    generation=common("generation"), build_sha256=common("build_sha256"),
                    payload_sha256=common("payload_sha256"),
                    packages=[versions[k] for k in sorted(versions)],
                    held=any(g["held"] for g in groups),
                    calls=sum(g["calls"] for g in groups) if len(groups) <= 1 else None)
