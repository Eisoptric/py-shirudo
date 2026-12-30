"""Portable R1 guards and M1 method selectors. Each manifest binds one slot.

The trusted receiver supplies both the local binding and its persisted generation
floor. Verify the *original bytes* with the configured signature verifier. Only a
verified, scope-matched snapshot should be passed to the runtime for atomic
installation. The receiver advances its floor on successful installation only.
The builders produce data, never signatures, script text or executable code.
"""

import base64
from dataclasses import dataclass
import hashlib
import json
import re

from depend_shirudo_spec.errors import TreeError, TrustError
from depend_shirudo_spec.trust import UnsignedVerifier

SCHEMA = 2
FORMAT = "depend-shirudo.guard-r1"
METHOD_FORMAT = "depend-shirudo.method-m1"
RUNTIMES = frozenset(("cpython", "node", "jvm", "dotnet", "go", "cpp", "rust", "php", "ruby", "beam"))
MAX_GENERATION = 2_147_483_647
MAX_DOCUMENT_BYTES = 4096
MAX_PAYLOAD_BYTES = 512
MAX_SIGNATURE_BYTES = 64 << 10
MAX_ENVELOPE_BYTES = 96 << 10

_BINDING = ("service", "runtime", "build_sha256", "target")
_FIELDS = frozenset((*_BINDING, "schema", "format", "generation", "mode", "payload_sha256"))


@dataclass(frozen=True, slots=True)
class VerifiedUpdate:
    service: str
    runtime: str
    build_sha256: str
    target: str
    generation: int
    mode: str
    limit: int
    prefix: str
    payload_sha256: str


@dataclass(frozen=True, slots=True)
class VerifiedMethod:
    service: str
    runtime: str
    build_sha256: str
    target: str
    generation: int
    mode: str
    variant: int
    previous: int
    payload_sha256: str

    @property
    def active(self):
        return self.previous if self.mode == "observe" else self.variant


def _need(condition, message):
    if not condition:
        raise TreeError(message, "invalid_adapter_update")


def _serialize(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate field")
        result[key] = value
    return result


def _parse(data):
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise TreeError("expected UTF-8 JSON", "invalid_adapter_update") from None
    _need(type(obj) is dict, "expected an object")
    return obj


def decode_envelope(raw: bytes) -> tuple[bytes, bytes, bytes]:
    """Unpack transport bytes only. Pass the result to verify_update before use."""
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_ENVELOPE_BYTES, "invalid envelope size")
    envelope = _parse(raw)
    _need(envelope.keys() == {"manifest", "signature", "payload"}, "unexpected envelope fields")

    def decode(field, maximum):
        text = envelope[field]
        _need(type(text) is str and 0 < len(text) <= 4 * ((maximum + 2) // 3),
              f"invalid {field} size")
        try:
            data = base64.b64decode(text, validate=True)
        except ValueError:
            raise TreeError(f"invalid {field} encoding", "invalid_adapter_update") from None
        _need(0 < len(data) <= maximum, f"invalid {field} size")
        _need(base64.b64encode(data).decode("ascii") == text, f"noncanonical {field} encoding")
        return data

    return (decode("manifest", MAX_DOCUMENT_BYTES), decode("signature", MAX_SIGNATURE_BYTES),
            decode("payload", MAX_PAYLOAD_BYTES))


def _matches(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _validate_manifest(doc, expected_format):
    _need(doc.keys() == _FIELDS, "unexpected manifest fields")
    _need(type(doc["schema"]) is int and doc["schema"] == SCHEMA, "unsupported manifest schema")
    _need(expected_format in (FORMAT, METHOD_FORMAT) and doc["format"] == expected_format,
          "unsupported policy format")
    _need(_matches(r"[a-z0-9][a-z0-9._-]{0,63}", doc["service"]), "invalid service")
    _need(type(doc["runtime"]) is str and doc["runtime"] in RUNTIMES, "unsupported runtime")
    _need(_matches(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", doc["target"]), "invalid target")
    for name in ("build_sha256", "payload_sha256"):
        _need(_matches(r"[0-9a-f]{64}", doc[name]), "invalid digest")
    _need(type(doc["generation"]) is int and 1 <= doc["generation"] <= MAX_GENERATION,
          "invalid generation")
    _need(doc["mode"] in ("observe", "enforce", "off"), "invalid mode")


def _guard(limit, prefix):
    _need(type(limit) is int and 1 <= limit <= 4096, "invalid byte limit")
    _need(_matches(r"[A-Za-z]{1,16}", prefix), "invalid prefix")
    return limit, prefix


def policy_bytes(limit: int, prefix: str) -> bytes:
    """Use (0, "-") for an explicit withdrawal, including its own payload digest."""
    if type(limit) is int and limit == 0 and prefix == "-":
        return _serialize({"op": "withdraw"})
    _guard(limit, prefix)
    return _serialize({"op": "guard", "limit": limit, "prefix": prefix})


def _read_policy(payload, mode):
    _need(type(payload) is bytes and 0 < len(payload) <= MAX_PAYLOAD_BYTES, "invalid payload size")
    rule = _parse(payload)
    if mode == "off":
        _need(rule == {"op": "withdraw"}, "withdrawal requires a tombstone")
        return 0, "-"
    _need(rule.keys() == {"op", "limit", "prefix"} and rule["op"] == "guard", "invalid guard")
    return _guard(rule["limit"], rule["prefix"])


def policy_fields(payload: bytes, mode: str) -> tuple[int, str]:
    """Parse R1 data for offline analysis. This gives no authority to install it."""
    _need(type(mode) is str and mode in ("off", "observe", "enforce"), "invalid mode")
    return _read_policy(payload, mode)


def method_bytes(variant: int, previous: int = 0) -> bytes:
    """IDs index the method table in this exact build. Zero withdraws."""
    _need(all(type(n) is int and 0 <= n <= 65535 for n in (variant, previous)),
          "invalid method index")
    _need(variant != 0 or previous == 0, "withdrawal must restore the original")
    return _serialize({"op": "method", "variant": variant, "previous": previous})


def _read_method(payload, mode):
    _need(type(payload) is bytes and 0 < len(payload) <= MAX_PAYLOAD_BYTES, "invalid payload size")
    rule = _parse(payload)
    _need(rule.keys() == {"op", "variant", "previous"} and rule["op"] == "method", "invalid selector")
    variant, previous = rule["variant"], rule["previous"]
    _need(payload == method_bytes(variant, previous), "expected canonical method data")
    _need((mode == "off") == (variant == 0), "unexpected method index")
    return variant, previous


def manifest_bytes(*, service: str, runtime: str, build_sha256: str, target: str,
                   generation: int, mode: str, payload: bytes, format: str = FORMAT) -> bytes:
    """Build a deterministic unsigned document after checking its payload."""
    if format == METHOD_FORMAT:
        _read_method(payload, mode)
    else:
        _read_policy(payload, mode)
    doc = dict(schema=SCHEMA, format=format, service=service, runtime=runtime,
               build_sha256=build_sha256, target=target, generation=generation,
               mode=mode, payload_sha256=hashlib.sha256(payload).hexdigest())
    _validate_manifest(doc, format)
    return _serialize(doc)


def verify_update(document: bytes, signature: bytes, payload: bytes, verifier, *,
                  service: str, runtime: str, build_sha256: str, target: str,
                  previous_generation: int = 0, format: str = FORMAT) -> VerifiedUpdate | VerifiedMethod:
    """Check signature, target binding, monotone revision and the enrolled data format.

    The configured verifier must raise on failure, as MLDSAVerifier does.
    No unsigned fallback, including the v1 test double, is permitted.
    """
    _need(type(document) is bytes and 0 < len(document) <= MAX_DOCUMENT_BYTES, "invalid manifest size")
    _need(type(payload) is bytes and 0 < len(payload) <= MAX_PAYLOAD_BYTES, "invalid payload size")
    if type(signature) is not bytes or not 0 < len(signature) <= MAX_SIGNATURE_BYTES:
        raise TrustError("a detached signature is required")
    if isinstance(verifier, UnsignedVerifier) or not callable(getattr(verifier, "verify", None)):
        raise TrustError("a trusted signature verifier is required")
    if verifier.verify(document, signature) is False:
        raise TrustError("signature rejected")
    doc = _parse(document)
    _validate_manifest(doc, format)
    if tuple(doc[key] for key in _BINDING) != (service, runtime, build_sha256, target):
        raise TreeError("update is for another slot", "adapter_scope_mismatch")
    _need(type(previous_generation) is int and 0 <= previous_generation <= MAX_GENERATION,
          "invalid generation floor")
    if doc["generation"] <= previous_generation:
        raise TreeError("generation must advance", "tree_rollback")
    if doc["payload_sha256"] != hashlib.sha256(payload).hexdigest():
        raise TreeError("payload digest mismatch", "payload_mismatch")
    if format == METHOD_FORMAT:
        variant, previous = _read_method(payload, doc["mode"])
        return VerifiedMethod(service, runtime, build_sha256, target, doc["generation"],
                              doc["mode"], variant, previous, doc["payload_sha256"])
    limit, prefix = _read_policy(payload, doc["mode"])
    return VerifiedUpdate(service, runtime, build_sha256, target, doc["generation"],
                          doc["mode"], limit, prefix, doc["payload_sha256"])
