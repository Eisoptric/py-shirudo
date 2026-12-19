"""Runs INSIDE a container next to the service. Looks at the service from
outside, the way a stranger would.

    python probe.py surface http://service:8770
        Find the service's endpoints. Prints REDTEAM_SURFACE {json}.

    python probe.py reads http://service:8770 /job/surface.json
        Call every endpoint that can be called as it is (GET, no
        credentials, no parameters). Prints one "  ok    <name>  " or
        "  FAIL  <name>  " line each: the generic form of ordinary traffic,
        for a service that has no traffic script of its own.

This file stands alone: it is mounted into the container by itself and
uses only the standard library.
"""

import json
import sys
import urllib.error
import urllib.request

SURFACE = "REDTEAM_SURFACE "
# Where services commonly publish a description of their API.
DESCRIPTION_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api/openapi.json",
                     "/api/v1/openapi.json", "/api-docs", "/swagger/v1/swagger.json"]
# Tried when there is no description.
COMMON_PATHS = ["/", "/health", "/healthz", "/status", "/version", "/metrics", "/docs", "/api",
                "/api/v1", "/login", "/auth/login", "/users", "/products", "/orders", "/search",
                "/upload", "/files", "/admin", "/graphql", "/webhook", "/robots.txt"]
METHODS = ("get", "post", "put", "patch", "delete")


def fetch(url, timeout=10):
    """(status, body bytes). A refused or failed connection is status 0."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status, response.read(4_000_000)
    except urllib.error.HTTPError as error:
        return error.code, error.read(100_000)
    except (urllib.error.URLError, OSError):
        return 0, b""


# -- from a published description ---------------------------------------------

def follow_reference(document, schema):
    """A schema, with one ``$ref`` to elsewhere in the document followed."""
    reference = schema.get("$ref") if isinstance(schema, dict) else None
    if not reference or not reference.startswith("#/"):
        return schema if isinstance(schema, dict) else {}
    found = document
    for part in reference[2:].split("/"):
        found = found.get(part, {}) if isinstance(found, dict) else {}
    return found if isinstance(found, dict) else {}


def type_name(document, schema):
    schema = follow_reference(document, schema)
    if "type" in schema:
        if schema["type"] == "array":
            return "array of " + type_name(document, schema.get("items", {}))
        return str(schema["type"])
    for key in ("anyOf", "oneOf"):
        if key in schema:
            return " or ".join(type_name(document, option) for option in schema[key])
    return "object" if "properties" in schema else "any"


def read_operation(document, method, path, operation, shared_parameters):
    endpoint = {"method": method.upper(), "path": path,
                "summary": str(operation.get("summary") or "")[:120],
                "parameters": [], "body_types": [], "body_fields": {},
                "wants_credentials": bool(operation.get("security") or document.get("security"))}
    for parameter in list(shared_parameters) + list(operation.get("parameters", [])):
        parameter = follow_reference(document, parameter)
        name = str(parameter.get("name", ""))
        endpoint["parameters"].append({
            "name": name, "in": parameter.get("in"), "required": bool(parameter.get("required")),
            "type": type_name(document, parameter.get("schema", {}))})
        if parameter.get("in") == "header" and name.lower() in ("authorization", "x-api-key"):
            endpoint["wants_credentials"] = True
    body = follow_reference(document, operation.get("requestBody", {}))
    for content_type, content in (body.get("content") or {}).items():
        endpoint["body_types"].append(content_type)
        schema = follow_reference(document, content.get("schema", {}))
        for field_name, field_schema in (schema.get("properties") or {}).items():
            endpoint["body_fields"][field_name] = type_name(document, field_schema)
    return endpoint


def surface_from_description(document):
    endpoints = []
    for path, item in sorted((document.get("paths") or {}).items()):
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters", [])
        for method in METHODS:
            operation = item.get(method)
            if isinstance(operation, dict):
                endpoints.append(read_operation(document, method, path, operation, shared))
    title = str((document.get("info") or {}).get("title") or "")
    return {"endpoints": endpoints, "found_by": "api description", "title": title}


# -- by trying paths ------------------------------------------------------------

def surface_from_probing(base):
    endpoints = []
    for path in COMMON_PATHS:
        status, _ = fetch(base + path)
        if status in (0, 404):
            continue
        endpoints.append({"method": "GET", "path": path, "summary": f"answered {status}",
                          "parameters": [], "body_types": [], "body_fields": {},
                          "wants_credentials": status in (401, 403)})
    return {"endpoints": endpoints, "found_by": "probing", "title": ""}


def find_surface(base):
    for path in DESCRIPTION_PATHS:
        status, body = fetch(base + path)
        if status != 200:
            continue
        try:
            document = json.loads(body)
        except ValueError:
            continue
        if isinstance(document, dict) and isinstance(document.get("paths"), dict):
            return surface_from_description(document)
    return surface_from_probing(base)


# -- ordinary reads ---------------------------------------------------------------

def call_reads(base, surface):
    for endpoint in surface.get("endpoints", []):
        if endpoint["method"] != "GET" or endpoint["wants_credentials"] or "{" in endpoint["path"]:
            continue
        if any(parameter.get("required") for parameter in endpoint["parameters"]):
            continue
        status, _ = fetch(base + endpoint["path"])
        worked = 200 <= status < 400
        print(f"  {'ok  ' if worked else 'FAIL'}  GET {endpoint['path']}  ", flush=True)


def main(arguments):
    mode, base = arguments[0], arguments[1].rstrip("/")
    if mode == "surface":
        print("\n" + SURFACE + json.dumps(find_surface(base)), flush=True)
    elif mode == "reads":
        with open(arguments[2], encoding="utf-8") as file:
            call_reads(base, json.load(file))


if __name__ == "__main__":
    main(sys.argv[1:])
