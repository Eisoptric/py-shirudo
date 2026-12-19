"""A dependency and what is known to be wrong with it."""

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

    def is_one_of(self, ids):
        """True if any of ``ids`` names this vulnerability."""
        return bool(set(self.names) & set(ids))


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
