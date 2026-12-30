"""Advisories, and the findings the pipeline makes of them.

An advisory is the advisory database's record of one vulnerability:

    {"id": "GHSA-...", "aliases": ["CVE-..."], "summary": ..., "details": ...,
     "fixed_in": ["3.1.4"], "references": ["https://github.com/..."]}

A finding is an advisory that applies to a package a service runs:

    {"package": "jinja2", "version": "3.1.2", "loaded": True,
     "modules": ["jinja2", "jinja2.filters"], "advisory": {...}}

The scan remembers what became of each finding under a key made of the
advisory's id, the package and its version.
"""

import re

from depend_shirudo_spec import versions

VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.!+_-]{0,40}$")


def finding_key(advisory_id, package, version):
    return f"{advisory_id}|{package}=={version}"


def key_of(finding):
    return finding_key(finding["advisory"]["id"], finding["package"], finding["version"])


def names_of(advisory):
    """Every id one vulnerability goes by."""
    return {advisory["id"]} | set(advisory.get("aliases", []))


def fixed_version(advisory, installed):
    """The lowest fixed release above the installed one, or None."""
    later = []
    for candidate in advisory.get("fixed_in", []):
        try:
            if VERSION.match(candidate) and versions.matches(candidate, f">{installed}"):
                later.append((versions.release(candidate), candidate))
        except ValueError:
            continue
    if not later:
        return None
    return min(later)[1]


def describe(finding):
    """A finding as text, for a model."""
    advisory = finding["advisory"]
    fixed_in = ", ".join(advisory.get("fixed_in", [])) or "unknown"
    return (f"Package: {finding['package']} {finding['version']} (installed, vulnerable)\n"
            f"Advisory {advisory['id']} {' '.join(advisory.get('aliases', []))}\n"
            f"Fixed in: {fixed_in}\n\n"
            f"{advisory.get('summary', '')}\n\n{advisory.get('details', '')}")


def merge(findings):
    """One finding for several advisories that name the same function.

    A function takes one upatch, so these are closed together or not at all.
    The fix to check against is the release that fixes all of them.
    """
    first = findings[0]
    if len(findings) == 1:
        return first
    advisories = [finding["advisory"] for finding in findings]

    newest_fix = None
    fixes = [fixed_version(advisory, first["version"]) for advisory in advisories]
    if all(fixes):
        newest_fix = max(fixes, key=versions.release)

    other_names = set()
    references = set()
    for advisory in advisories:
        other_names |= names_of(advisory)
        references |= set(advisory.get("references", []))
    other_names.discard(advisories[0]["id"])

    summaries = [advisory.get("summary", "") for advisory in advisories]
    sections = [f"### {advisory['id']}: {advisory.get('summary', '')}\n\n"
                f"{advisory.get('details', '')}" for advisory in advisories]
    merged = dict(first)
    merged["members"] = findings
    merged["advisory"] = {
        "id": advisories[0]["id"], "aliases": sorted(other_names),
        "summary": "; ".join(summaries), "details": "\n\n".join(sections),
        "fixed_in": [newest_fix] if newest_fix else [],
        "references": sorted(references),
    }
    return merged


def mark_handled(state, finding, outcome):
    """Record what became of a finding, under each id it goes by. A merged
    finding marks each of its members too."""
    for name in names_of(finding["advisory"]):
        state[finding_key(name, finding["package"], finding["version"])] = outcome
    for member in finding.get("members", []):
        mark_handled(state, member, outcome)


def modules_a_fix_touches(diff, known_modules):
    """The modules whose files an upstream fix changes, or None when that
    cannot be told from the diff.

    ``known_modules`` are modules of the package (those a process imported):
    they say where in a repository path the package begins, so that
    ``src/PIL/TiffImagePlugin.py`` is read as ``PIL.TiffImagePlugin``.
    """
    roots = {module.split(".")[0] for module in known_modules or []}
    paths = []
    for line in (diff or "").splitlines():
        if line.startswith("diff --git ") and " b/" in line:
            paths.append(line.rsplit(" b/", 1)[1].strip())
    if not paths or not roots:
        return None
    modules = set()
    for path in paths:
        parts = path[:-len(".py")].split("/") if path.endswith(".py") else None
        if parts is None:
            return None
        start = next((index for index, part in enumerate(parts) if part in roots), None)
        if start is None:
            return None      # not under the package as it is installed: cannot tell
        if parts[-1] == "__init__":
            parts = parts[:-1]
        modules.add(".".join(parts[start:]))
    return sorted(modules)
