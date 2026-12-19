"""What a service shows of itself to someone outside: its endpoints.

This is all a black-box attacker has to plan with. The red team finds it
out for itself (infrastructure/probe.py): from the API description the
service publishes, if it publishes one, and otherwise by trying well-known
paths.
"""

import hashlib
import json
from dataclasses import asdict, dataclass, field

FROM_DESCRIPTION = "api description"     # the service published an OpenAPI document
FROM_PROBING = "probing"                 # found by trying paths


@dataclass
class Endpoint:
    method: str                    # "GET", "POST", ...
    path: str                      # "/orders/{order_id}"
    summary: str = ""
    parameters: list = field(default_factory=list)   # {"name", "in", "required", "type"}
    body_types: list = field(default_factory=list)   # content types the body may have
    body_fields: dict = field(default_factory=dict)  # field name -> type, when described
    wants_credentials: bool = False                  # an Authorization header or a security rule

    def name(self):
        return f"{self.method} {self.path}"

    def has_path_parameters(self):
        return "{" in self.path

    def describe(self):
        """One endpoint as a few lines of text, for a prompt."""
        lines = [self.name() + (f"   {self.summary}" if self.summary else "")]
        for parameter in self.parameters:
            required = "required" if parameter.get("required") else "optional"
            lines.append(f"    {parameter.get('in')} parameter {parameter.get('name')}: "
                         f"{parameter.get('type') or 'any'}, {required}")
        if self.body_types:
            lines.append("    body: " + ", ".join(self.body_types))
        for field_name, field_type in self.body_fields.items():
            lines.append(f"      {field_name}: {field_type}")
        if self.wants_credentials:
            lines.append("    asks for credentials")
        return "\n".join(lines)


@dataclass
class Surface:
    endpoints: list = field(default_factory=list)
    found_by: str = FROM_PROBING
    title: str = ""

    def describe(self):
        return "\n".join(endpoint.describe() for endpoint in self.endpoints)

    def open_endpoints(self):
        """The endpoints that ask for no credentials."""
        return [endpoint for endpoint in self.endpoints if not endpoint.wants_credentials]

    def safe_reads(self):
        """GET endpoints that can be called as they are: no credentials, no
        path parameters, no required query parameters."""
        reads = []
        for endpoint in self.open_endpoints():
            if endpoint.method != "GET" or endpoint.has_path_parameters():
                continue
            if any(parameter.get("required") for parameter in endpoint.parameters):
                continue
            reads.append(endpoint)
        return reads

    def digest(self):
        """Changes when the surface does; what was planned for one surface
        is not reused for another."""
        text = json.dumps(self.to_dict(), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def to_dict(self):
        return asdict(self)


def surface_from_dict(document):
    endpoints = [Endpoint(**entry) for entry in document.get("endpoints", [])]
    return Surface(endpoints=endpoints, found_by=document.get("found_by", FROM_PROBING),
                   title=document.get("title", ""))
