"""Exact equivalence checks for the R1 decision specification, without running code.

The two predicates are UTF-8 byte length > limit and a case-sensitive ASCII
prefix match. They admit a finite partition even for unbounded string lengths.
The claims here are about the rules, not any particular runtime implementation.
"""

from dataclasses import dataclass, field

from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TreeError


@dataclass(frozen=True)
class _Rule:
    mode: str
    limit: int
    prefix: str

    @classmethod
    def parse(cls, mode, payload):
        return cls(mode, *adapter.policy_fields(payload, mode))

    def decision(self, longest, size):
        if self.mode == "off":
            return "pass"
        if size > self.limit or longest.startswith(self.prefix):
            return "would_block" if self.mode == "observe" else "blocked"
        return "pass"


def _classes(reference, candidate):
    """Each pair represents all labels in one nonempty equivalence class.

    Matched prefixes form a chain. Knowing the longest match (or none)
    determines every match. Its ASCII length is the minimum feasible byte
    count. Every larger count is possible by padding with a nonletter ASCII
    character. Beyond that minimum, only limit + 1 can change a decision.
    """
    active = [rule for rule in (reference, candidate) if rule.mode != "off"]
    cuts = {rule.limit + 1 for rule in active}
    for longest in sorted({""} | {rule.prefix for rule in active}):
        minimum = len(longest)
        for size in sorted({minimum} | {cut for cut in cuts if cut > minimum}):
            yield longest, size


_PROPERTIES = {
    "same_decisions": lambda before, after: before == after,
    "same_original_calls": lambda before, after: (before == "blocked") == (after == "blocked"),
    "preserves_original_calls": lambda before, after: before == "blocked" or after != "blocked",
}


@dataclass(frozen=True, kw_only=True)
class R1Contract:
    """Public reference and intended mode fixed by the Operator for one run."""

    reference_mode: str
    reference_payload: bytes = field(repr=False)
    candidate_mode: str
    reference: _Rule = field(init=False, repr=False)

    def __post_init__(self):
        reference = _Rule.parse(self.reference_mode, self.reference_payload)
        object.__setattr__(self, "reference", reference)
        if type(self.candidate_mode) is not str or self.candidate_mode not in ("off", "observe", "enforce"):
            raise ValueError("invalid candidate mode")

    def verify(self, source: str):
        """Check this exact candidate. Expose decision pairs, never example labels."""
        report = {"scope": adapter.FORMAT, "method": "exact_partition", "classes_checked": 0,
                  "properties": {name: "unknown" for name in _PROPERTIES}, "differences": {}}
        if type(source) is not str or len(source) > adapter.MAX_PAYLOAD_BYTES:
            return report
        try:
            candidate = _Rule.parse(self.candidate_mode, source.encode("utf-8"))
        except (TreeError, UnicodeError):
            return report
        differences = report["differences"]
        for longest, size in _classes(self.reference, candidate):
            before = self.reference.decision(longest, size)
            after = candidate.decision(longest, size)
            report["classes_checked"] += 1
            for name, holds in _PROPERTIES.items():
                if not holds(before, after):
                    differences.setdefault(name, {"before": before, "after": after})
        report["properties"] = {name: "counterexample" if name in differences else "proved"
                                for name in report["properties"]}
        return report
