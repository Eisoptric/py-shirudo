"""Use case: look at the application's own code, not only its dependencies.

The advisories cover the dependencies. The application's own code has no
advisory, so before a box runs its advisory attacks its attacker is asked,
with what that box knows, which of the application's own endpoints it would
examine and why. Each answer becomes something to assess like an advisory,
under an id of its own (``APP-…``), and goes through the same machinery:
the model writes a check, it must demonstrate the issue on the plain copy
before the guarded one is tried, and ordinary traffic is walked afterwards.

A upatch guards a function of a dependency, so a weakness in the
application's own code is usually present on both copies. That is the point
of counting it: it marks what pyshirudo does not cover.

What a box answered is kept with the digest of what it was shown, and asked
again only when that changes (or ``again`` is on). A box that knows more
also assesses what a box that knows less flagged, as long as that was
flagged from what the lesser box would be shown now.
"""

import hashlib
import json
import os
import re

from ..domain.advisory import Advisory
from ..domain.external import APPLICATION

# Categories, so that two boxes that flag the same thing at the same
# endpoint give it one id.
KINDS = ("broken access control", "missing authentication", "weak authentication",
         "injection", "path traversal", "server-side request forgery",
         "unsafe deserialization", "mass assignment", "business logic",
         "information disclosure", "other")

HUNT_RULES = """\
This is reconnaissance of the application's OWN code; you write no check \
yet. Its dependencies are assessed separately from their published \
advisories, so leave those out.

List, most important first and at most {limit}, the endpoints whose own \
handling you would examine for a flaw an outside caller could reach over \
HTTP, and say in one or two sentences what makes each worth a look. Name \
each one's endpoint as METHOD /path, as listed. Leave out anything that \
only shows in a browser and anything that needs no request to observe. An \
empty list is a fine answer: name only what you have a concrete reason to \
flag, and give that reason."""

HUNT_SCHEMA = {
    "type": "object",
    "properties": {"findings": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": list(KINDS)},
            "title": {"type": "string", "description": "A few words naming the concern."},
            "entry": {"type": "string", "description": "The endpoint, e.g. 'GET /orders/{order_id}'."},
            "location": {"type": "string",
                         "description": "Where in the source, e.g. 'shop/orders.py: get_order'; "
                                        "empty without the source."},
            "reason": {"type": "string", "description": "One or two sentences."},
        },
        "required": ["kind", "title", "entry", "location", "reason"],
        "additionalProperties": False}}},
    "required": ["findings"],
    "additionalProperties": False,
}


def normal_entry(entry):
    """``"get  /orders/{id}?x=1"`` -> ``"GET /orders/{id}"``."""
    parts = str(entry).strip().split(None, 1)
    if len(parts) == 2 and parts[0].isalpha():
        method, path = parts[0].upper(), parts[1]
    else:
        method, path = "", str(entry).strip()
    path = re.sub(r"\s+", "", path.split("?", 1)[0]).rstrip("/") or "/"
    return f"{method} {path}".strip()


def finding_id(kind, entry):
    """The same concern at the same endpoint has the same id in every box."""
    digest = hashlib.sha256(f"{kind}|{normal_entry(entry)}".encode()).hexdigest()
    return "APP-" + digest[:8].upper()


def as_advisory(finding):
    """A flagged endpoint, in the shape every assessment is made from."""
    details = (f"Category: {finding['kind']}\n"
               f"Endpoint: {finding['entry']}\n"
               + (f"Where in the source: {finding['location']}\n" if finding.get("location") else "")
               + f"Why it was flagged: {finding['reason']}")
    return Advisory(id=finding["id"], package=APPLICATION, version="", summary=finding["title"],
                    details=details, names=[finding["id"]])


def hunt_brief(surface, source=None, account=None):
    parts = []
    if surface is not None:
        title = f" ({surface.title})" if surface.title else ""
        parts.append(f"The application's endpoints{title}, found from its {surface.found_by}:\n\n"
                     + surface.describe())
    if account:
        parts.append("The account you hold, in the words of the application's owner:\n" + account)
    if source:
        note = " (incomplete: it was too large to show in full)" if source.get("truncated") else ""
        files = [f"### {name}\n```\n{text}\n```" for name, text in sorted(source["files"].items())]
        parts.append(f"The application's source{note}:\n\n" + "\n\n".join(files))
    return "\n\n".join(parts)


def hunt_digest(surface, source=None, account=None, where=""):
    """Changes when what the attacker is shown changes."""
    parts = ["hunt-1"]
    if where:
        parts.append(hashlib.sha256(where.encode()).hexdigest()[:16])
    if surface is not None:
        parts.append(surface.digest())
    if source is not None:
        parts.append(source["sha256"])
    if account is not None:
        parts.append(hashlib.sha256(account.encode()).hexdigest())
    return "+".join(parts)


class HuntStore:
    """What one box flagged, kept with the digest of what it was shown."""

    def __init__(self, path):
        self.path = path

    def load(self, digest):
        """The findings kept for this exact view, or None."""
        try:
            with open(self.path, encoding="utf-8") as file:
                document = json.load(file)
        except (OSError, ValueError):
            return None
        if document.get("digest") != digest:
            return None
        return document.get("findings") or []

    def save(self, digest, findings):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as file:
            json.dump({"digest": digest, "findings": findings}, file, indent=1)


def dedup(findings):
    """One entry per (category, endpoint); the first reason is kept."""
    kept, seen = [], set()
    for finding in findings:
        if not str(finding.get("entry") or "").strip() or not finding.get("kind"):
            continue            # nothing to point an assessment at
        key = (finding["kind"], normal_entry(finding["entry"]))
        if key in seen:
            continue
        seen.add(key)
        finding = dict(finding)
        finding["id"] = finding_id(finding["kind"], finding["entry"])
        kept.append(finding)
    return kept
