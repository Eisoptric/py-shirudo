"""What the targets reported, read back from the files the service keeps.

A target writes one report per process. Here they are put together: which
packages are installed and imported anywhere, and what each process says
about each upatch.
"""

import json
import os
import time

ONLINE_WITHIN = 60   # seconds since the last report or heartbeat


def _files(paths):
    files = []
    for path in paths:
        if os.path.isdir(path):
            files += sorted(os.path.join(path, n) for n in os.listdir(path) if n.endswith(".json"))
        else:
            files.append(path)
    return files


def nothing():
    return {"modes": set(), "hits": 0, "refused": set(), "counts": {}, "tripped": {}}


def _counted(entry, age):
    return dict({name: entry.get(name) or 0 for name in ("calls", "hits", "faults")}, age=age)


def upatches(paths):
    """What the reporting processes say about each upatch: id -> the modes it
    runs in, how often it refused (or would have), and why it is not loaded
    where it is not. ``counts`` has what each process counted since it loaded
    it: (payload, mode) -> process -> its ``calls``, ``hits`` (refused, or would
    have) and ``faults`` (the upatch itself failed), and the ``age`` of the
    report in seconds. ``tripped`` has the same for the processes whose circuit
    breaker took it out."""
    seen = {}
    for file in _files(paths):
        with open(file, encoding="utf-8") as f:
            doc = json.load(f)
            age = time.time() - os.fstat(f.fileno()).st_mtime
        report = doc.get("upatches") or {}
        # With its start time: a restarted process may get the same pid and counts from 0.
        process = f"{os.path.basename(file)}|{doc.get('started')}"
        for u in report.get("loaded", []):
            entry = seen.setdefault(u["id"], nothing())
            entry["modes"].add((u["payload_sha256"], u.get("mode", "enforce")))
            entry["hits"] += u.get("hits", 0)
            counts = entry["counts"].setdefault((u["payload_sha256"], u.get("mode", "enforce")), {})
            counts[process] = _counted(u, age)
        for u in report.get("not_loaded", []):
            entry = seen.setdefault(u["id"], nothing())
            entry["refused"].add((u["payload_sha256"], u["category"]))
            # A target from before the breaker looked at the share of calls says no mode.
            if u["category"] == "breaker_tripped" and u.get("mode"):
                counts = entry["tripped"].setdefault((u["payload_sha256"], u["mode"]), {})
                counts[process] = _counted(u, age)
    return seen


def merge(paths):
    """One inventory from several files (a file or a directory of them).
    A package version counts as loaded if any process loaded it."""
    merged = {}
    for file in _files(paths):
        with open(file, encoding="utf-8") as f:
            doc = json.load(f)
        for p in doc.get("packages", []):
            entry = merged.setdefault((p["name"], p["version"]), {"loaded": False, "modules": set()})
            entry["loaded"] = entry["loaded"] or bool(p.get("loaded"))
            if "modules" not in p:
                entry["modules"] = None  # an older report: which modules is unknown
            elif entry["modules"] is not None:
                entry["modules"] |= set(p["modules"])
    return [{"name": n, "version": v, "loaded": e["loaded"],
             "modules": None if e["modules"] is None else sorted(e["modules"])}
            for (n, v), e in sorted(merged.items())]
