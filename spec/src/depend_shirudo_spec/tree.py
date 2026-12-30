"""The upatch tree: an append-only list of ``add`` / ``delete`` operations.

One JSON document per generation. Every change publishes a new document
whose ``generation`` is one higher and which still holds every earlier
operation. A node walks the operations in ``seq`` order; the last
operation for an id wins.

    {"schema": 1, "tree_id": "demo", "generation": 2, "operations": [
      {"seq": 1, "op": "add", "id": "files-traversal",
       "target": "vulnlib.files:read_user_file",
       "payload_sha256": "<hex>", "fixes": ["CVE-..."],
       "selector": {"python": ">=3.10", "dist": "vulnlib", "specifier": "<1.4.2"},
       "source_sha256": "<hex of the target's .py file>",
       "mode": "observe"},          optional; "enforce" when absent
      {"seq": 2, "op": "delete", "id": "files-traversal"}]}
"""

import json
import re

from depend_shirudo_spec.errors import TreeError

SCHEMA = 1
MAX_TREE_BYTES = 1 << 20
MAX_BLOB_BYTES = 256 << 10

_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SELECTOR_KEYS = {"python", "dist", "specifier"}
_ADD_KEYS = {"seq", "op", "id", "target", "payload_sha256", "fixes", "selector", "source_sha256",
             "mode"}
MODES = ("enforce", "observe")
_DELETE_KEYS = {"seq", "op", "id"}


class Operation:
    __slots__ = ("seq", "op", "id", "target", "payload_sha256", "fixes", "selector",
                 "source_sha256", "mode")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        if self.op == "add" and self.mode is None:
            self.mode = "enforce"

    def to_json(self):
        if self.op == "delete":
            return {"seq": self.seq, "op": "delete", "id": self.id}
        out = {
            "seq": self.seq, "op": "add", "id": self.id, "target": self.target,
            "payload_sha256": self.payload_sha256, "fixes": self.fixes,
            "selector": self.selector,
        }
        if self.source_sha256:
            out["source_sha256"] = self.source_sha256
        if self.mode != "enforce":
            out["mode"] = self.mode
        return out


class Tree:
    def __init__(self, tree_id, generation, operations):
        self.tree_id = tree_id
        self.generation = generation
        self.operations = operations

    def desired(self):
        """The upatches a node should have loaded: id -> add Operation."""
        want = {}
        for op in self.operations:
            if op.op == "add":
                want[op.id] = op
            else:
                want.pop(op.id, None)
        return want

    def dumps(self):
        doc = {
            "schema": SCHEMA, "tree_id": self.tree_id, "generation": self.generation,
            "operations": [op.to_json() for op in self.operations],
        }
        return (json.dumps(doc, indent=1, sort_keys=False) + "\n").encode("utf-8")


def _need(cond, why):
    if not cond:
        raise TreeError(why)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def parse(document):
    """Strictly parse a tree document. Unknown keys are refused."""
    _need(len(document) <= MAX_TREE_BYTES, "tree document is too large")
    try:
        doc = json.loads(document.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise TreeError(f"tree document is not JSON: {e}") from None
    _need(isinstance(doc, dict), "tree document is not an object")
    _need(set(doc) == {"schema", "tree_id", "generation", "operations"}, "unexpected top-level keys")
    _need(doc["schema"] == SCHEMA, f"unsupported schema {doc['schema']!r}")
    _need(isinstance(doc["tree_id"], str) and _ID.match(doc["tree_id"]), "bad tree_id")
    _need(_is_int(doc["generation"]) and doc["generation"] >= 1, "bad generation")
    _need(isinstance(doc["operations"], list), "operations is not a list")

    ops = []
    for i, raw in enumerate(doc["operations"], start=1):
        where = f"operation {i}"
        _need(isinstance(raw, dict), f"{where}: not an object")
        _need(raw.get("seq") == i and _is_int(raw.get("seq")), f"{where}: seq must be {i}")
        _need(isinstance(raw.get("id"), str) and _ID.match(raw["id"]), f"{where}: bad id")
        kind = raw.get("op")
        if kind == "delete":
            _need(set(raw) == _DELETE_KEYS, f"{where}: unexpected keys")
            ops.append(Operation(seq=i, op="delete", id=raw["id"]))
            continue
        _need(kind == "add", f"{where}: op must be 'add' or 'delete'")
        _need(set(raw) <= _ADD_KEYS, f"{where}: unexpected keys")
        target = raw.get("target")
        _need(isinstance(target, str) and ":" in target, f"{where}: bad target")
        _need(isinstance(raw.get("payload_sha256"), str) and _HEX64.match(raw["payload_sha256"]),
              f"{where}: bad payload_sha256")
        fixes = raw.get("fixes", [])
        _need(isinstance(fixes, list) and all(isinstance(f, str) for f in fixes), f"{where}: bad fixes")
        selector = raw.get("selector", {})
        _need(isinstance(selector, dict) and set(selector) <= _SELECTOR_KEYS
              and all(isinstance(v, str) for v in selector.values()), f"{where}: bad selector")
        _need(("specifier" in selector) <= ("dist" in selector), f"{where}: specifier needs dist")
        source_sha = raw.get("source_sha256")
        _need(source_sha is None or (isinstance(source_sha, str) and _HEX64.match(source_sha)),
              f"{where}: bad source_sha256")
        _need(raw.get("mode", "enforce") in MODES, f"{where}: bad mode")
        ops.append(Operation(
            mode=raw.get("mode", "enforce"),
            seq=i, op="add", id=raw["id"], target=target,
            payload_sha256=raw["payload_sha256"], fixes=fixes, selector=selector,
            source_sha256=source_sha,
        ))
    return Tree(doc["tree_id"], doc["generation"], ops)
