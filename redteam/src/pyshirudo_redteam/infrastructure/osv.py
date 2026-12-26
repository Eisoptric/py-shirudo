"""The OSV advisory database (https://osv.dev)."""

import json
import urllib.error
import urllib.parse
import urllib.request

from ..domain.advisory import Advisory, first_fixed, without_duplicates
from .lockfile import normal_name

API = "https://api.osv.dev/v1"


class OsvError(Exception):
    pass


def _request(path, body=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(API + path, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise OsvError(f"OSV query failed: {getattr(error, 'reason', error)}") from None


def advisory_ids(packages):
    """For each package, the ids of the advisories that affect its version."""
    queries = []
    for package in packages:
        queries.append({"package": {"name": package.name, "ecosystem": "PyPI"},
                        "version": package.version})
    results = _request("/querybatch", {"queries": queries}).get("results", [])
    ids_per_package = []
    for index in range(len(packages)):
        result = results[index] if index < len(results) else {}
        ids_per_package.append([vuln["id"] for vuln in result.get("vulns", [])])
    return ids_per_package


def fixed_releases(record, name):
    """Every release a record says fixes it, for the package called ``name``."""
    found = []
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") != "PyPI" or normal_name(str(package.get("name", ""))) != name:
            continue
        for span in affected.get("ranges") or []:
            if span.get("type") != "ECOSYSTEM":
                continue
            found += [str(event["fixed"]) for event in span.get("events") or [] if "fixed" in event]
    return found


def advisory(advisory_id, package):
    """One advisory in full."""
    record = _request("/vulns/" + urllib.parse.quote(advisory_id, safe=""))
    names = [record["id"]] + list(record.get("aliases", []))
    return Advisory(id=record["id"], package=package.name, version=package.version,
                    summary=record.get("summary", ""), details=record.get("details", ""),
                    names=names,
                    fixed=first_fixed(fixed_releases(record, normal_name(package.name)),
                                      package.version))


def advisories_for(packages):
    """Every advisory for the locked versions, each vulnerability once."""
    found = []
    for package, ids in zip(packages, advisory_ids(packages)):
        # GHSA ids first: when one vulnerability has several entries, keep that one.
        ordered = sorted(ids, key=lambda advisory_id: (not advisory_id.startswith("GHSA-"), advisory_id))
        already_named = set()
        for advisory_id in ordered:
            if advisory_id in already_named:
                continue
            entry = advisory(advisory_id, package)
            already_named.update(entry.names)
            found.append(entry)
    return without_duplicates(found)
