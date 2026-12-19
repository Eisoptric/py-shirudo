"""Use case: look at the service from outside and write down what it shows.

The red team does this itself; it does not ask the operator. A fresh, plain
copy of the service is started and probed: first for a published API
description, then, if there is none, for well-known paths.
"""

from ..domain.surface import surface_from_dict

PROBE_COPY = 900      # a copy number no attack uses


def discover_surface(make_copies, log=print):
    """The service's surface, or None if nothing answered."""
    with make_copies(PROBE_COPY) as copies:
        if not copies.wait_until_answering(copies.plain):
            log("reconnaissance: the service did not answer")
            return None
        found = copies.discover_surface(copies.plain)
    if not found or not found.get("endpoints"):
        log("reconnaissance: the service showed no endpoints")
        return None
    surface = surface_from_dict(found)
    open_count = len(surface.open_endpoints())
    log(f"reconnaissance: {len(surface.endpoints)} endpoints from the service's "
        f"{surface.found_by}; {open_count} ask for no credentials")
    return surface
