"""Triage: can one function guard against this advisory, and which one?

One model call per advisory, independent of every other. The model reads
the advisory and the upstream fix and answers "guard", "unsure" or
"upgrade_only". "unsure" goes on to a build, which settles by running code
what reading could not.
"""

from depend_shirudo_op.domain import advisory as advisories
from depend_shirudo_op.infrastructure import upstream
from depend_shirudo_op.infrastructure.models.base import reading, system_prompt

# What triage decided to do with a finding.
TO_BUILD = "to_build"
UPGRADE_ONLY = "upgrade_only"
NO_FIX_RELEASED = "no_fix_released"

TRIAGE_SYSTEM = """\
You are triaging a security advisory for depend-shirudo, a defensive tool that \
hot-patches a running Python service which cannot upgrade a vulnerable \
dependency yet. It can do exactly one thing: replace ONE pure-Python \
function with a version that inspects the arguments (or the result), \
refuses malicious calls by raising, and otherwise calls the original.

Decide whether that is enough for this advisory, using the advisory and \
the upstream fix. Answer with one of three verdicts.
- "guard": one function exists where refusing bad input closes the hole.
- "unsure": it might work and you cannot tell from what you were shown. \
For example the flaw is in native code but a Python function sits in front \
of it and may be able to refuse by the shape of the input; the fix touches \
several places but one function looks like the choke point; or no fix is \
shown but the advisory names a function. A build is then attempted and \
decides the question by running code, so "unsure" costs a build and loses \
nothing else.
- "upgrade_only": you are sure no single function can do it. The flaw is \
in data or a default, not in a call (a certificate list, a configuration \
value); malicious and legitimate input are indistinguishable at every \
Python function on the path; there is no Python function in front of the \
native code at all; or closing it means switching off a documented feature.

For "guard" and "unsure", name the function as `module:qualname` (for a \
method, `package.module:Class.method`) and give the file that defines it, \
relative to the package's install root (for example `tornado/web.py`). \
Prefer the function the fix changes; pick the one every vulnerable path \
goes through.

When you hesitate between "unsure" and "upgrade_only", say "unsure": a \
wasted build is cheaper than a vulnerability left open that could have \
been closed."""

TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["guard", "unsure", "upgrade_only"]},
        "reason": {"type": "string", "description": "Two or three sentences."},
        "target": {"type": "string", "description": "module:qualname, or empty."},
        "source_file": {"type": "string", "description": "Path of the defining file, or empty."},
    },
    "required": ["verdict", "reason", "target", "source_file"],
    "additionalProperties": False,
}


def ask(model, finding, diff):
    """The model's verdict: ``{"verdict", "reason", "target", "source_file"}``."""
    shown_fix = f"```diff\n{diff}\n```" if diff else "(none could be fetched)"
    user = (advisories.describe(finding) + "\n\nUpstream fix (non-test Python changes):\n"
            + shown_fix)
    with reading(model):       # it reads and judges; it writes nothing
        return model._call(system_prompt(model, "triage", TRIAGE_SYSTEM), user, TRIAGE_SCHEMA)


def assess(finding, model, fetch=None, diff=None):
    """Triage one finding. Returns ``(record, diff)``. The record's
    ``outcome`` is TO_BUILD, UPGRADE_ONLY or NO_FIX_RELEASED. ``diff`` is the
    upstream fix if the caller has fetched it already."""
    advisory = finding["advisory"]
    record = {"advisory": advisory["id"], "package": finding["package"],
              "version": finding["version"], "case": None}
    fixed = advisories.fixed_version(advisory, finding["version"])
    if fixed is None:
        record.update(outcome=NO_FIX_RELEASED,
                      reason="no fixed release to check an oracle against")
        return record, ""
    if diff is None:
        diff = upstream.fix_diff(advisory, fetch)
    verdict = ask(model, finding, diff)
    record.update(triage=verdict, fixed_version=fixed, reason=verdict["reason"])
    # "guard" and "unsure" both go on: the build settles what triage could not.
    record["outcome"] = UPGRADE_ONLY if verdict["verdict"] == "upgrade_only" else TO_BUILD
    return record, diff
