"""Look up advisories for a PyPI package version on OSV (osv.dev).

OSV aggregates the GitHub Advisory Database and the PyPA advisory
database. Queries carry only a package name and version. Advisory text is
third-party input: it is shown to people and models as data.
"""

import json
import urllib.error
import urllib.parse
import urllib.request

from depend_shirudo_op.errors import ForgeError

_API = "https://api.osv.dev/v1"


def _post(path, body):
    req = urllib.request.Request(_API + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            return json.load(response)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ForgeError(f"OSV query failed: {getattr(error, 'reason', error)}", "osv_error") from None


def _fixed_in(vuln, package):
    fixed = []
    for affected in vuln.get("affected", []):
        if affected.get("package", {}).get("name", "").lower() != package.lower():
            continue
        for rng in affected.get("ranges", []):
            fixed += [event["fixed"] for event in rng.get("events", []) if "fixed" in event]
    return sorted(set(fixed))


def _get(path):
    try:
        with urllib.request.urlopen(_API + path, timeout=20) as response:
            return json.load(response)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ForgeError(f"OSV query failed: {getattr(error, 'reason', error)}", "osv_error") from None


def _record(entry, package):
    return {
        "id": entry["id"],
        "aliases": entry.get("aliases", []),
        "summary": entry.get("summary", ""),
        "details": entry.get("details", ""),
        "fixed_in": _fixed_in(entry, package),
        "references": [reference["url"] for reference in entry.get("references", []) if "url" in reference],
    }


BATCH = 1000      # queries in one request


def query_batch(packages):
    """Advisory ids for many ``(name, version)`` pairs: a list of id lists,
    in the order given."""
    ids_per_package = []
    for start in range(0, len(packages), BATCH):
        chunk = packages[start:start + BATCH]
        queries = [{"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
                   for name, version in chunk]
        results = _post("/querybatch", {"queries": queries}).get("results", [])
        for index in range(len(chunk)):
            result = results[index] if index < len(results) else {}
            ids_per_package.append([entry["id"] for entry in result.get("vulns", [])])
    return ids_per_package


def get(vuln_id, package):
    """One advisory in the shape ``query`` returns."""
    return _record(_get("/vulns/" + urllib.parse.quote(vuln_id, safe="")), package)


def query(package, version):
    """Advisories that affect ``package==version``, one dict each."""
    body = {"package": {"name": package, "ecosystem": "PyPI"}, "version": version}
    out, token = [], None
    while True:
        if token:
            body["page_token"] = token
        page = _post("/query", body)
        for entry in page.get("vulns", []):
            out.append(_record(entry, package))
        token = page.get("next_page_token")
        if not token:
            return out
