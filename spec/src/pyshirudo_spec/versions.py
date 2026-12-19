"""A small subset of PEP 440 matching, enough for selectors.

Compares numeric release segments only (``1.2.3``); pre/post/dev tags are
ignored. Clauses: ``==``, ``!=``, ``>=``, ``<=``, ``>``, ``<``, joined by
commas. ``==1.2.*`` matches a prefix.
"""

import re

_CLAUSE = re.compile(r"^\s*(==|!=|>=|<=|>|<)\s*v?(\d+(?:\.\d+)*)(\.\*)?\s*$")
_RELEASE = re.compile(r"^\s*v?(\d+(?:\.\d+)*)")


def release(version):
    m = _RELEASE.match(version)
    if not m:
        raise ValueError(f"unparseable version '{version}'")
    return tuple(int(p) for p in m.group(1).split("."))


def _pad(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def matches(version, specifier):
    """True when ``version`` (a string or int tuple) satisfies ``specifier``."""
    have = release(version) if isinstance(version, str) else tuple(version)
    for clause in specifier.split(","):
        if not clause.strip():
            continue
        m = _CLAUSE.match(clause)
        if not m:
            raise ValueError(f"unsupported specifier clause '{clause.strip()}'")
        op, want, star = m.group(1), tuple(int(p) for p in m.group(2).split(".")), m.group(3)
        if star:
            if op not in ("==", "!="):
                raise ValueError("'.*' only works with == and !=")
            hit = have[:len(want)] == want
            ok = hit if op == "==" else not hit
        else:
            a, b = _pad(have, want)
            ok = {
                "==": a == b, "!=": a != b, ">=": a >= b,
                "<=": a <= b, ">": a > b, "<": a < b,
            }[op]
        if not ok:
            return False
    return True
