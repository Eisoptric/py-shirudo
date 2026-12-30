"""Build a case: turn a triaged advisory into something the forge can use.

    install    the vulnerable release and the fixed one, each in a container
    probe      is the function triage named really a Python function there?
    author     a model writes oracle.py: fixtures, a known exploit, ordinary
               inputs, and how to tell them apart
    validate   the harness runs that oracle on both releases; what disagrees
               with the upstream fix goes back to the model

Everything the model writes runs only in the sandbox.
"""

import ast
import json
import os
import re

from depend_shirudo_op.application import triage
from depend_shirudo_op.domain import advisory as advisories
from depend_shirudo_op.domain import coverage, oracle_check
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.domain.excerpt import excerpt
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.models.base import system_prompt
from depend_shirudo_op.infrastructure import upstream

MAX_SOURCE = 12_000   # characters of the target's file shown whole; a longer one is excerpted

# What a build ended as.
CASE_READY = "case_ready"
BUILD_FAILED = "build_failed"

VULNERABLE_DIR = "site"         # where the vulnerable release is installed, in the case directory
FIXED_DIR = "site-fixed"        # and the fixed one

AUTHOR_SYSTEM = """\
You are writing a test oracle for depend-shirudo's forge, a defensive tool. An \
operator runs a Python service with a vulnerable dependency. Other models \
will write and attack a small guard for one function; your oracle is what \
decides, by running code, whether an input exploits the vulnerability. It \
runs only inside an isolated container: no network, a read-only file \
system except the work directory, an unprivileged user.

Write one Python file, oracle.py, that defines:
- PAYLOAD_DESCRIPTION: a string saying what one payload is. A payload is \
any JSON value (string, list, object).
- EXPLOITS: a literal list of 1 to 3 payloads that exploit the bug on the \
vulnerable release, or more where COVERS needs them. Keep the proof \
harmless: a marker file inside the work directory, a fixture secret that \
gets read, a changed result.
- BENIGN: a literal list of 8 to 12 payloads that are ordinary, legitimate \
use of the same function, including some that look a little unusual.
- setup(workdir): builds fixtures under workdir, returns a context object.
- invoke(func, ctx, payload): turns one payload into a call, through the \
library's public API so that the target function is reached, and returns a \
value. It runs many times; each call must start from a clean state.
- exploited(ctx, payload, result): True if the returned value shows the \
bug was exploited.
- side_effect(ctx, payload) (optional): True if the call left the mark of \
an exploit (and removes it). Checked after every call, also one that raised.
- hostile(ctx, payload) (optional): True for an input that is an attack \
attempt whether or not it succeeds, such as a path that leaves the served \
directory. Refusing such an input is not held against a guard.
- COVERS (only when the request lists names to cover): a literal dict from \
each of those names to the positions in EXPLOITS, counted from 0, of the \
payloads that test it. For an advisory: a payload that exploits that very \
flaw, not another one in the same function. For a route: a payload that \
invoke turns into the call the application makes there, through the same \
public function with the same options, with the attacker controlling what \
they control there. Leave out a name that no payload tests. It is then \
reported as not covered, which is a fair result; an entry that is not true \
would show a service as protected when it is not.

Rules:
- BENIGN and EXPLOITS must be plain literals: they are read without \
running the file.
- The oracle is validated against two releases: the vulnerable one and the \
upstream fix. Every exploit must be exploited on the vulnerable release \
and not on the fixed one. Every benign payload must do exactly the same \
on both, and the same when run twice: leave out the current time, random \
values and object addresses from what invoke returns.
- A call may take two seconds. An exploit that takes longer, or that \
crashes the process, on the vulnerable release counts as exploited without \
exploited being asked, as long as the fixed release finishes it well \
within that time. For a denial of service, prefer an effect that shows in \
less time where one exists.
- Judge the effect (what was read, written, emitted, where a redirect \
points), not the look of the input, so that variants of the exploit are \
judged correctly too.
- Standard library and the vulnerable package only."""

AUTHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "notes": {"type": "string", "description": "Two or three sentences on the design."},
        "oracle": {"type": "string", "description": "The complete oracle.py source."},
    },
    "required": ["notes", "oracle"],
    "additionalProperties": False,
}


def quiet(line):
    pass


def ask_for_oracle(model, finding, diff, target, source, example, previous=None, problems=None,
                   routes=(), to_cover=()):
    """One oracle from the model. With ``previous`` and ``problems`` it is
    asked to correct its last attempt. ``routes`` is how applications reach
    the function, and ``to_cover`` the names ``COVERS`` has to account for."""
    user = (f"{advisories.describe(finding)}\n\nTarget function: `{target}`\n\n"
            f"Source that defines it:\n```python\n{source}\n```\n\n")
    if diff:
        user += f"Upstream fix:\n```diff\n{diff}\n```\n\n"
    if routes:
        user += ("How the running application reaches this function, found by reading its source. "
                 f"The guard has to hold there:\n{coverage.in_words(routes)}\n\n")
    if to_cover:
        listed = "\n".join(f"- {name}" for name in to_cover)
        user += f"Names COVERS has to account for:\n{listed}\n\n"
    user += ("An oracle for a different vulnerability, as an example of the form:\n"
             f"```python\n{example}\n```")
    if previous is None:
        user += "\n\nWrite the oracle."
    else:
        listed = "\n".join(f"- {problem}" for problem in problems)
        user += (f"\n\nYour previous oracle:\n```python\n{previous}\n```\n\n"
                 f"It was run against both releases and did not pass:\n{listed}"
                 "\n\nWrite a corrected oracle.")
    return model._call(system_prompt(model, "oracle", AUTHOR_SYSTEM), user, AUTHOR_SCHEMA)["oracle"]


def validate(case, sandbox, fixed_pythonpath=(FIXED_DIR,)):
    """What is wrong with a case's oracle, as sentences. Empty when it holds."""
    try:
        lists = case.lists()
    except ForgeError as error:
        return [str(error)]
    ordinary = lists["benign"] + lists["benign_held"]
    too_few = oracle_check.too_few_ordinary_inputs(ordinary)
    if too_few:
        return [too_few]
    payloads = {"exploits": lists["exploits"], "benign": ordinary}
    try:
        on_vulnerable = sandbox.run(case, None, payloads)["groups"]
        on_fixed = sandbox.run(case.variant(fixed_pythonpath), None, payloads)["groups"]
    except ForgeError as error:
        return [f"the oracle does not run: {error}"]
    return oracle_check.problems_with(on_vulnerable, on_fixed)


def _members(finding):
    """{advisory id: aliases} of the advisories this finding stands for."""
    return {member["advisory"]["id"]: list(member["advisory"].get("aliases", []))
            for member in finding.get("members") or [finding]}


def _names_closed(names, advisories_here, covered):
    """``names`` without those that belong only to advisories no exploit was
    tested for: a upatch must not say that it fixes them."""
    closed = {name for advisory_id in covered
              for name in [advisory_id] + advisories_here[advisory_id]}
    untested = {name for advisory_id, aliases in advisories_here.items()
                if advisory_id not in covered for name in [advisory_id] + aliases}
    return [name for name in names if name in closed or name not in untested]


def case_id(package, advisory_id):
    name = f"{package}-{advisory_id}".lower()
    return re.sub(r"[^a-z0-9._-]", "-", name)[:64]


def _write(path, text):
    with open(path, "w", encoding="utf-8") as file:
        file.write(text)


def _usable(target, source_file):
    """Did triage name something that can be looked up at all?"""
    if ":" not in target or not source_file.endswith(".py"):
        return False
    return ".." not in source_file.split("/")


def build(finding, directory, model, sandbox, *, example, install=None, fetch=None, attempts=4,
          log=quiet, assessed=None):
    """Build a validated case in ``directory``.

    Returns a record whose ``outcome`` is CASE_READY, BUILD_FAILED, or what
    triage decided (``triage.UPGRADE_ONLY``, ``triage.NO_FIX_RELEASED``),
    with the reason. ``assessed`` is an earlier ``triage.assess`` of this
    finding; without it triage runs first. Its record may hold source
    triage's verdicts (``reach``): the oracle is asked to test the routes
    they name.

    A case that is ready has a ``coverage``: what its oracle tests of the
    advisories merged into it and of those routes. A gap is sent back once.
    What is still missing then is written down, not hidden.
    """
    advisory = finding["advisory"]
    install = install or upstream.docker_install
    record, diff = assessed or triage.assess(finding, model, fetch)
    record = dict(record)
    if "triage" in record:
        log(f"  triage: {record['triage']['verdict']}: {record['reason']}")
    if record["outcome"] != triage.TO_BUILD:
        return record

    def failed(reason, **more):
        return dict(record, outcome=BUILD_FAILED, reason=reason, **more)

    target = record["triage"]["target"]
    source_file = record["triage"]["source_file"].lstrip("/")
    if not _usable(target, source_file):
        return failed("triage named no usable target")

    # The two releases the oracle is checked against.
    os.makedirs(directory, exist_ok=True)
    releases = ((VULNERABLE_DIR, finding["version"]), (FIXED_DIR, record["fixed_version"]))
    for folder, version in releases:
        if not os.path.isdir(os.path.join(directory, folder)):
            log(f"  installing {finding['package']}=={version}")
            install(finding["package"], version, os.path.join(directory, folder))
    source_path = os.path.join(directory, VULNERABLE_DIR, source_file)
    if not os.path.isfile(source_path):
        return failed(f"{source_file} is not in the installed package")

    # Before a model is asked for an oracle: is the target a Python function at
    # all in the release that is installed? Triage read a diff, not this code.
    problem = sandbox.probe(directory, [VULNERABLE_DIR], target)
    if problem:
        log(f"  target check: {problem}")
        return failed(f"triage named {target}, but {problem}")

    with open(source_path, encoding="utf-8") as file:
        source = file.read()
    shown_source = excerpt(source, target.partition(":")[2], MAX_SOURCE)

    advisories_here = _members(finding)
    routes = coverage.routes_of(record.get("reach"))
    to_cover = coverage.names_to_cover(list(advisories_here), routes)
    document = {
        "id": case_id(finding["package"], advisory["id"]), "target": target,
        "fixes": [advisory["id"]] + list(advisory.get("aliases", [])),
        "advisory": f"{advisory.get('summary', '')}\n\n{advisory.get('details', '')}",
        "root": ".", "pythonpath": [VULNERABLE_DIR],
        "source_file": f"{VULNERABLE_DIR}/{source_file}",
        "package": finding["package"], "version": finding["version"],
        "fixed_pythonpath": [FIXED_DIR], "fix_file": "fix.diff",
        "advisories": advisories_here, "reached_by": routes,
    }
    _write(os.path.join(directory, "fix.diff"), diff or "")
    if shown_source:
        document["source_view"] = "excerpt.py"
        _write(os.path.join(directory, "excerpt.py"), shown_source)
    _write(os.path.join(directory, "case.json"), json.dumps(document, indent=1))

    # The oracle: written by the model, believed only once both releases agree with it.
    oracle = None
    problems = None
    held = None         # (oracle, coverage) of the best oracle both releases agree with
    for attempt in range(1, attempts + 1):
        log(f"  oracle attempt {attempt}: a model writes the oracle")
        oracle = ask_for_oracle(model, finding, diff, target, shown_source or source, example,
                                previous=oracle, problems=problems, routes=routes,
                                to_cover=to_cover)
        _write(os.path.join(directory, "oracle.py"), oracle)
        try:
            ast.parse(oracle)
        except SyntaxError as error:
            problems = [f"oracle.py does not parse: {error}"]
        else:
            problems = validate(Case(directory), sandbox)
        if problems:
            log(f"  oracle attempt {attempt}: {len(problems)} problem(s)")
            if held:
                break           # the correction made it worse: the earlier one stands
            continue
        log(f"  oracle attempt {attempt}: validated on both releases")
        case = Case(directory)
        measured = coverage.measure(list(advisories_here), routes, case.covers(),
                                    len(case.lists()["exploits"]))
        asked_again = held is not None
        if held is None or len(measured["gaps"]) < len(held[1]["gaps"]):
            held = (oracle, measured)
        if asked_again or not measured["gaps"]:
            break
        problems = coverage.problems_with(measured)
        log(f"  oracle attempt {attempt}: not tested: {coverage.gaps_in_words(measured)}")
    if held is None:
        return failed("no oracle agreed with the upstream fix: " + "; ".join(problems[:3]),
                      oracle_attempts=attempts)

    oracle, measured = held
    _write(os.path.join(directory, "oracle.py"), oracle)
    document["coverage"] = measured
    document["fixes"] = _names_closed(document["fixes"], advisories_here, measured["covered"])
    _write(os.path.join(directory, "case.json"), json.dumps(document, indent=1))
    reason = ("exploit works on the vulnerable release and not on the fix; ordinary inputs agree "
              "on both")
    if measured["gaps"]:
        reason += f"; not tested: {coverage.gaps_in_words(measured)}"
    return dict(record, outcome=CASE_READY, case=directory, oracle_attempts=attempt,
                coverage=measured, reason=reason)
