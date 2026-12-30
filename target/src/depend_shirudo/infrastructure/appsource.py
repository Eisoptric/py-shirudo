"""The application's own source, for an operator that is allowed to read it.

Off unless asked for:

    DEPEND_SHIRUDO_SEND_SOURCE=1     include the application's Python source in
                                reports
    DEPEND_SHIRUDO_SOURCE_DIR=/app   which source: every .py file under this
                                directory. Without it, the files of the
                                modules this process has imported that are
                                not installed packages or the standard
                                library.

With the source an operator can tell whether the application ever reaches a
vulnerable function, and build no upatch for one it does not. Without it the
operator knows only which modules were imported. The source leaves the
process and is read by the operator's model service: do not switch this on
for code that may not go there.
"""

import hashlib
import os
import sys
import sysconfig
import time

MAX_FILE = 60_000       # characters of one file
MAX_TOTAL = 300_000     # characters in all; the rest is left out and said so
RESEND = 3600           # seconds between two full copies, for an operator that lost its own

_TRUE = ("1", "true", "yes", "on")


def enabled():
    return os.environ.get("DEPEND_SHIRUDO_SEND_SOURCE", "").strip().lower() in _TRUE


def _installed():
    """Directories whose contents are not the application: the standard
    library, installed packages, and depend-shirudo itself."""
    # This file is depend_shirudo/infrastructure/appsource.py: the package is one directory up.
    roots = {os.path.dirname(os.path.dirname(os.path.abspath(__file__)))}
    for name in ("stdlib", "platstdlib", "purelib", "platlib"):
        try:
            path = sysconfig.get_path(name)
        except Exception:
            path = None
        if path:
            roots.add(os.path.realpath(path))
    for path in sys.path:
        if path.rstrip(os.sep).endswith(("site-packages", "dist-packages")):
            roots.add(os.path.realpath(path))
    return tuple(r + os.sep for r in roots)


def _paths():
    directory = os.environ.get("DEPEND_SHIRUDO_SOURCE_DIR")
    if directory:
        directory = os.path.realpath(directory)
        found = []
        for base, dirs, names in os.walk(directory):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".")
                             and d not in ("__pycache__", "node_modules", "site-packages"))
            found += [os.path.join(base, n) for n in sorted(names) if n.endswith(".py")]
        return directory, found
    installed = _installed()
    found = set()
    for module in list(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if not path or not path.endswith(".py"):
            continue
        path = os.path.realpath(path)
        if not path.startswith(installed) and os.path.isfile(path):
            found.add(path)
    found = sorted(found)
    try:
        root = os.path.commonpath([os.path.dirname(p) for p in found]) if found else ""
    except ValueError:
        root = ""
    return root, found


def collect():
    """``{"sha256", "files": {relative path: text}, "truncated"}``, or None
    when there is nothing to send."""
    root, paths = _paths()
    files, total, truncated = {}, 0, False
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(MAX_FILE + 1)
        except OSError:
            continue
        if len(text) > MAX_FILE:
            text, truncated = text[:MAX_FILE], True
        if total + len(text) > MAX_TOTAL:
            truncated = True
            break
        total += len(text)
        files[os.path.relpath(path, root) if root else os.path.basename(path)] = text
    if not files:
        return None
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + files[name].encode() + b"\0")
    return {"sha256": digest.hexdigest(), "files": files, "truncated": truncated}


class Sender:
    """Decides what of the source goes into one report: all of it when it
    changed or was last sent long ago, otherwise only its digest."""

    def __init__(self):
        self._sent = None      # (sha256, when): the last full copy known to have gone out
        self._offered = None

    def for_report(self):
        if not enabled():
            return None
        try:
            source = collect()
        except Exception:
            return None
        if source is None:
            return None
        now = time.time()
        if self._sent and self._sent[0] == source["sha256"] and now - self._sent[1] < RESEND:
            return {"sha256": source["sha256"]}
        self._offered = (source["sha256"], now)
        return source

    def delivered(self):
        """The report that carried the full copy went out. Until this is
        called every report carries it again: an operator that was not
        there to take it must not be left with a digest it cannot resolve."""
        if self._offered:
            self._sent, self._offered = self._offered, None
