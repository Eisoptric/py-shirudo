"""What this process has installed, and which of it is actually imported.

The operator looks up advisories for these packages. A vulnerable package
nobody imported cannot be reached, so ``loaded`` tells it which to leave.

With ``DEPEND_SHIRUDO_INVENTORY_DIR`` set, the engine writes one file per
process there and rewrites it when more modules have been imported.
"""

import json
import os
import re
import socket
import sys
from importlib import metadata


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _requires(dist):
    """The distributions this one needs, by name. Requirements that apply
    only to an optional extra are left out; other markers are not evaluated,
    so a dependency for another platform may be listed and simply not be
    installed."""
    names = set()
    for requirement in dist.requires or []:
        if re.search(r";.*\bextra\s*==", requirement):
            continue
        m = _REQUIREMENT.match(requirement)
        if m:
            names.add(_norm(m.group(1)))
    return sorted(names)


def snapshot():
    tops = {}
    try:
        for top, dists in metadata.packages_distributions().items():
            for dist in dists:
                tops.setdefault(_norm(dist), set()).add(top)
    except Exception:
        pass
    modules = [name for name, module in list(sys.modules.items()) if module is not None]
    imported = {name.partition(".")[0] for name in modules}
    packages = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"] if dist.metadata else None
        if not name:
            continue
        key = _norm(name)
        mine = tops.get(key, set())
        packages[key] = {"name": key, "version": dist.version, "loaded": bool(mine & imported),
                         # What it depends on: the edges of the dependency chain.
                         "requires": _requires(dist),
                         # Which of its modules: a vulnerable function in a module nobody
                         # imported cannot be reached.
                         "modules": sorted(m for m in modules if m.partition(".")[0] in mine)}
    return {"schema": 1, "python": ".".join(map(str, sys.version_info[:3])),
            "packages": sorted(packages.values(), key=lambda p: p["name"])}


class Writer:
    """Writes the snapshot to ``directory``; again only when imports changed."""

    def __init__(self, directory, status=None):
        self.path = os.path.join(directory, f"{socket.gethostname()}-{os.getpid()}.json")
        self.status = status   # the engine's status(): which upatches this process runs
        self._seen = None

    def write(self):
        upatches = None
        if self.status is not None:
            state = self.status()
            upatches = {"generation": state["generation"], "loaded": state["loaded"],
                        "not_loaded": state["not_loaded"]}
        mark = (len(sys.modules), json.dumps(upatches, sort_keys=True))
        if mark == self._seen:
            return False
        self._seen = mark
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        doc = snapshot()
        if upatches is not None:
            doc["upatches"] = upatches
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
        os.replace(tmp, self.path)
        return True
