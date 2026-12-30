"""Which advisories are new for the packages a system runs.

``state`` maps a finding's key to what became of it, so that an advisory is
worked on once.
"""

from depend_shirudo_op.domain.advisory import finding_key, names_of
from depend_shirudo_op.infrastructure import osv


def _ghsa_first(advisory_id):
    """The same vulnerability is often listed twice (GHSA-... and PYSEC-...).
    The GHSA entry is looked at first and stands for both."""
    return (not advisory_id.startswith("GHSA-"), advisory_id)


def new_advisories(packages, state, include_unloaded=False):
    """One finding per advisory that is not in ``state`` yet. ``packages``
    is the merged inventory; packages a process has imported come first."""
    wanted = [package for package in packages if include_unloaded or package["loaded"]]
    wanted.sort(key=lambda package: (not package["loaded"], package["name"]))
    pins = [(package["name"], package["version"]) for package in wanted]

    findings = []
    for package, advisory_ids in zip(wanted, osv.query_batch(pins)):
        name = package["name"]
        version = package["version"]
        reported = set()      # every id already reported for this package, aliases included
        for advisory_id in sorted(advisory_ids, key=_ghsa_first):
            if advisory_id in reported or finding_key(advisory_id, name, version) in state:
                continue
            advisory = osv.get(advisory_id, name)
            names = names_of(advisory)
            handled_under_another_name = any(
                finding_key(other, name, version) in state for other in names)
            already_reported = bool(names & reported)
            reported |= names
            if handled_under_another_name or already_reported:
                continue
            findings.append({"package": name, "version": version, "loaded": package["loaded"],
                             "modules": package.get("modules"), "advisory": advisory})
    return findings
