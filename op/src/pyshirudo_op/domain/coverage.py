"""What a upatch was tested against, and what it was not.

A candidate can hold against everything the forge threw at it and still
leave open a way in that nobody tried. That must be said, or a function
counts as protected when it is not. Three things can be missing:

    advisory   several advisories were merged because they name one function,
               and no exploit of the oracle is for this one
    route      source triage found how the application reaches the function,
               and no exploit goes in that way
    attempt    an attack hung or crashed the target with and without the
               upatch, and nothing could say whether that is this
               vulnerability

A coverage is what the operator writes down about one upatch:

    {"covered": ["GHSA-..."],     the advisories an exploit was tested for
     "gaps": [{"kind": "advisory", "name": "GHSA-...", "detail": "..."}]}

A upatch with gaps, or with no coverage at all (made before this was
recorded, or written by hand), is protection in part.

Which exploit is for which name is what the oracle's author says in
``COVERS``. That the exploits work was measured; that they are for the names
they are given to was not.
"""

ADVISORY = "advisory"
ROUTE = "route"
ATTEMPT = "attempt"


def routes_of(verdicts):
    """The routes in source triage's verdicts: how each application reaches
    the function. A verdict that names no entry point adds nothing."""
    routes = []
    for verdict in verdicts or []:
        if verdict.get("verdict") == "unreachable" or not verdict.get("entry"):
            continue
        route = {name: verdict.get(name) or "" for name in ("service", "entry", "route", "reason")}
        if verdict.get("advisory"):
            route["advisory"] = verdict["advisory"]
        if route not in routes:
            routes.append(route)
    return routes


def route_name(route):
    return f"{route['service']}: {route['entry']}" if route.get("service") else route["entry"]


def names_to_cover(advisory_ids, routes):
    """What the oracle's author has to account for. One advisory alone needs
    no accounting: every exploit is for it."""
    names = list(advisory_ids) if len(advisory_ids) > 1 else []
    for route in routes:
        if route_name(route) not in names:
            names.append(route_name(route))
    return names


def in_words(routes):
    """The routes as text, for a model."""
    parts = []
    for route in routes:
        about = f" (for {route['advisory']})" if route.get("advisory") else ""
        steps = "\n".join(f"  {line}" for line in route["route"].splitlines() if line.strip())
        parts.append("\n".join(part for part in (
            f"- {route_name(route)}{about}", steps, f"  {route['reason']}" if route["reason"] else "")
            if part))
    return "\n".join(parts)


def _tested(name, covers, exploits):
    """Does ``COVERS`` give this name an exploit that exists?"""
    positions = covers.get(name)
    if not isinstance(positions, (list, tuple)):
        return False
    return any(isinstance(position, int) and not isinstance(position, bool)
               and 0 <= position < exploits for position in positions)


def measure(advisory_ids, routes, covers, exploits):
    """The coverage of an oracle with ``exploits`` validated exploits."""
    covers = covers if isinstance(covers, dict) else {}
    covered = []
    gaps = []
    for advisory_id in advisory_ids:
        if len(advisory_ids) == 1 or _tested(advisory_id, covers, exploits):
            covered.append(advisory_id)
        else:
            gaps.append({"kind": ADVISORY, "name": advisory_id,
                         "detail": "no exploit was tested for this advisory"})
    seen = set()
    for route in routes:
        name = route_name(route)
        if name in seen:
            continue
        seen.add(name)
        if not _tested(name, covers, exploits):
            gaps.append({"kind": ROUTE, "name": name,
                         "detail": "no exploit was tested the way the application uses the "
                                   "library on this route"})
    return {"covered": covered, "gaps": gaps}


def problems_with(coverage):
    """The gaps as sentences, for the model that wrote the oracle."""
    said = []
    for gap in coverage["gaps"]:
        if gap["kind"] == ADVISORY:
            said.append(f"COVERS gives no exploit for {gap['name']}: add one that exploits that "
                        "very flaw. If this function plays no part in it, leave it out of COVERS")
        elif gap["kind"] == ROUTE:
            said.append(f"COVERS gives no exploit for the route {gap['name']!r}: add one that "
                        "calls the library the way the application does there. If that cannot be "
                        "done in the oracle, leave it out of COVERS")
    return said


def with_unsettled(coverage, count):
    """The coverage after a forge run in which ``count`` attacks on the
    accepted candidate could not be judged."""
    if not count or coverage is None:
        return coverage
    gap = {"kind": ATTEMPT, "name": f"{count} attack(s)",
           "detail": "they hang or crash the call, and nothing says whether that is this "
                     "vulnerability, or crashed it once and not again"}
    return dict(coverage, gaps=coverage["gaps"] + [gap])


def for_advisory(coverage, advisory_id):
    """What of it concerns one advisory: that another one was not tested is
    no gap in the protection against this one."""
    if coverage is None:
        return None
    gaps = [gap for gap in coverage["gaps"]
            if gap["kind"] != ADVISORY or gap["name"] == advisory_id]
    return dict(coverage, gaps=gaps)


def is_partial(coverage):
    """True unless it is on record that nothing was left untested."""
    return not coverage or bool(coverage.get("gaps"))


def gaps_in_words(coverage):
    return "; ".join(f"{gap['name']}: {gap['detail']}" for gap in coverage["gaps"])
