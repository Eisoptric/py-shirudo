"""The source of an installed release, read from disk.

Whether a module can still be imported later is read off the package's
own source (``domain/imports.py``). This is where that source comes from:
the release is installed once into a directory the scan keeps, and its
Python files are read from there.
"""

import os

from depend_shirudo_op.infrastructure import upstream

MAX_FILE = 2_000_000     # characters of one file; a larger one is data, not code to read


def modules(package, version, directory, install=None):
    """``{module name: (source text, is a package)}`` for everything
    ``package==version`` installs. ``directory`` is where it is kept
    between passes; it is installed there the first time."""
    site = os.path.join(directory, f"{package}-{version}")
    if not os.path.isdir(site) or not os.listdir(site):
        (install or upstream.docker_install)(package, version, site)
    return read(site)


def read(site):
    """The Python modules under one ``site-packages`` directory."""
    found = {}
    for root, directories, files in os.walk(site):
        directories[:] = [name for name in directories
                          if not name.endswith((".dist-info", ".egg-info")) and name != "__pycache__"]
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(root, name)
            parts = os.path.relpath(path, site)[:-len(".py")].split(os.sep)
            is_package = parts[-1] == "__init__"
            if is_package:
                parts = parts[:-1]
            if not parts or not all(part.isidentifier() for part in parts):
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as file:
                    text = file.read(MAX_FILE)
            except OSError:
                continue
            found[".".join(parts)] = (text, is_package)
    return found
