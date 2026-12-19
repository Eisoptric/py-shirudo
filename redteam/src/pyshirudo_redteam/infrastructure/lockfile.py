"""Read a service's dependency lock: which packages, at which versions.

Read by what the file is, not by its name:

    requirements    ``name==version`` lines: pip-compile, ``pip freeze``,
                    ``uv pip compile``, a hand-pinned requirements file
    TOML            ``[[package]]`` tables with a name and a version:
                    ``poetry.lock``, ``uv.lock``, ``pdm.lock``
    JSON            ``Pipfile.lock``: ``default`` and ``develop``, each
                    package with a ``"version": "==x"``

Only what is pinned to one version is kept: an advisory applies to a
version, not to a range.
"""

import json
import re
import tomllib

from ..domain.advisory import LockedPackage

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s\;#,]+)")


class LockError(Exception):
    """The lock could not be read as any kind the red team knows."""


def normal_name(name):
    """The name as the package index spells it: lower case, dashes."""
    return re.sub(r"[-_.]+", "-", name).lower()


def read_lock(path):
    """Every pinned dependency in the lock, in file order, each once."""
    with open(path, encoding="utf-8") as lock:
        text = lock.read()
    packages = from_text(text)
    if not packages:
        raise LockError(f"{path} pins no package the red team can read: it knows requirements "
                        "files, poetry.lock, uv.lock, pdm.lock and Pipfile.lock")
    return packages


def from_text(text):
    stripped = text.lstrip()
    if stripped.startswith("{"):
        found = _from_pipfile_lock(text)
    elif re.search(r"^\[\[package\]\]", text, re.M):
        found = _from_toml(text)
    else:
        found = _from_requirements(text)
    packages, seen = [], set()
    for name, version in found:
        key = (normal_name(name), version)
        if key not in seen:
            seen.add(key)
            packages.append(LockedPackage(*key))
    return packages


def _from_requirements(text):
    for line in text.splitlines():
        match = _PIN.match(line.strip())
        if match:
            yield match.group(1), match.group(2)


def _from_toml(text):
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise LockError(f"the lock is not valid TOML: {error}") from None
    for package in document.get("package") or []:
        name, version = package.get("name"), package.get("version")
        # A package of the project itself (uv's "virtual" or "editable" source) has
        # no release to look up.
        source = package.get("source") or {}
        if isinstance(source, dict) and (source.get("virtual") or source.get("editable")):
            continue
        if isinstance(name, str) and isinstance(version, str):
            yield name, version


def _from_pipfile_lock(text):
    try:
        document = json.loads(text)
    except ValueError as error:
        raise LockError(f"the lock is not valid JSON: {error}") from None
    for section in ("default", "develop"):
        for name, entry in (document.get(section) or {}).items():
            version = entry.get("version") if isinstance(entry, dict) else None
            if isinstance(version, str) and version.startswith("=="):
                yield name, version[2:]
