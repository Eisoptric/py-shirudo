"""A dependency and what is known to be wrong with it."""

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class LockedPackage:
    """One line of a dependency lock: an exact version."""
    name: str
    version: str


@dataclass
class Advisory:
    """One vulnerability. ``names`` holds every id it is known under (GHSA,
    CVE, PYSEC), so that the same vulnerability is counted once."""
    id: str
    package: str
    version: str
    summary: str = ""
    details: str = ""
    names: list = field(default_factory=list)
    # The lowest release above ``version`` that fixes it, or "" when none is
    # known. An attack that also works there shows something else.
    fixed: str = ""

    def is_one_of(self, ids):
        """True if any of ``ids`` names this vulnerability."""
        return bool(set(self.names) & set(ids))


_FINAL_RELEASE = re.compile(r"^v?(\d+(?:\.\d+)*)$")


def _release(version):
    """``1.2.3`` as numbers, or None for anything that is not a final
    release (a pre-release, a post-release, a local version)."""
    found = _FINAL_RELEASE.match(str(version).strip())
    return tuple(int(part) for part in found.group(1).split(".")) if found else None


def first_fixed(candidates, installed):
    """The lowest of ``candidates`` above the installed release, or "".
    Only final releases are compared: what cannot be read is left out,
    so that a copy is never built from a guess."""
    have = _release(installed)
    if have is None:
        return ""
    later = []
    for candidate in candidates:
        release = _release(candidate)
        if release is None:
            continue
        width = max(len(release), len(have))
        if release + (0,) * (width - len(release)) > have + (0,) * (width - len(have)):
            later.append((release + (0,) * (8 - len(release)), str(candidate).strip()))
    return min(later)[1] if later else ""


def without_duplicates(advisories):
    """Keep the first advisory for each vulnerability of each package."""
    kept = []
    seen = {}
    for advisory in advisories:
        names_seen = seen.setdefault((advisory.package, advisory.version), set())
        if names_seen & set(advisory.names):
            names_seen.update(advisory.names)
            continue
        names_seen.update(advisory.names)
        kept.append(advisory)
    return kept
