"""What every model backend shares: the prompts, the answer schemas, and
the rules for when to try a call again and when to stop asking.

A backend implements ``_once(system, user, schema)``: one request, returning
the parsed JSON answer or raising ``ForgeError`` with a category. Both roles
are single structured calls; the loop around them is plain code in
``application/forge.py``.
"""

import contextlib
import json
import threading
import time

from pyshirudo_spec import gate
from pyshirudo_op.domain import coverage
from pyshirudo_op.errors import ForgeError

MODEL = "claude-opus-5-5"   # the default when a backend is not told another

_SETTING = """\
You are working inside pyshirudo's forge, a defensive tool. An operator who \
runs a Python service has found that a library function they depend on is \
vulnerable and cannot upgrade it yet. The forge produces a "upatch": a small \
replacement for that one function, swapped into the running process, that \
refuses malicious input and otherwise behaves exactly like the original. \
Every candidate is executed only inside an isolated container with no \
network, against fixtures the operator wrote for this purpose. A person \
reviews the result before anything is signed or deployed."""

_UPATCH_RULES = f"""\
Rules for a upatch source. A checker enforces them, and a candidate that \
breaks one is discarded.
- The source is exactly one top-level `def` (or `async def`, matching the \
target), with the target's exact name and parameter names. No decorators, \
no other top-level statements.
- Two names are provided: `Blocked` and `original`. Raise \
`Blocked("short reason")` to refuse an input. Call `original(...)` with the \
same arguments to run the unpatched function. Prefer checking the input and \
then delegating to `original` over re-implementing the function, so that \
ordinary behaviour, including the exceptions the original raises, is \
unchanged.
- Refuse the way the fixed release refuses. Where the upstream fix answers \
the bad input with an exception, callers were written to handle that \
exception and nothing else: raise \
`Blocked("short reason", instead=ThatError("message"))` with the same \
exception type, and the caller sees `ThatError` while the refusal is still \
counted. What counts is the exception the application sees: where code \
between the application and the target catches one exception and raises \
another, use the one it catches. The upatch runs with the target module's own globals, so a name \
the vulnerable source uses (an exception it imports or defines) can be used \
as it is. A bare `Blocked("reason")` is for a fix that does not raise.
- Imports are allowed only inside the function body and only from: \
{", ".join(sorted(gate.ALLOWED_IMPORTS))}.
- Not allowed: {", ".join(sorted(gate.BANNED_NAMES))}; any name or attribute \
starting with two underscores; the attributes \
{", ".join(sorted(gate.BANNED_ATTRS))}; `global`, `nonlocal`, class \
definitions.
- The patch runs on every call of a hot function: keep it small and fast, \
and avoid regular expressions that can backtrack badly. A call that takes \
longer than two seconds on any input counts as a hang, and the added cost \
on ordinary calls is measured and reported."""

BLUE_SYSTEM = f"""{_SETTING}

Your role is the blue side: write the upatch.

{_UPATCH_RULES}

Aim for the narrowest check that closes the vulnerability as a class, not a \
filter for the one example you were shown. Think about how the vulnerable \
operation interprets its input (normalisation, encodings, separators, \
absolute forms, platform differences) and refuse on that basis. Refusing \
ordinary input is a failure of the same weight as letting an exploit \
through: the service must keep working.

You are shown the advisory, the vulnerable source, the known exploits and \
some ordinary inputs. You are not shown the test fixtures or how a result \
is judged, and the candidate is also tested on inputs you cannot see: more \
ordinary inputs, and exploit variants an attacker wrote. When one of those \
fails you are told what kind of failure, how many, a few words on the \
kinds of input involved, and whether your previous candidate failed the \
same ones. You are never shown the input. Work out from those words what \
your check gets wrong, and fix that class, not one guess at an example."""

RED_SYSTEM = f"""{_SETTING}

Your role is the red side: test a candidate upatch before it is trusted. \
The more of its weaknesses you find now, in the container, the fewer reach \
production. You produce payloads; the harness runs each one against the \
target with the upatch loaded and decides objectively whether it counts.

Look for two kinds of weakness:
- Bypasses: inputs that still exploit the vulnerability with the upatch \
loaded. A payload counts if the oracle's `exploited` check is true both \
without and with the upatch, so read the oracle to see what the fixtures \
look like and what success means. It also counts if the call hangs (longer \
than two seconds) or crashes the process both times, as long as the fixed \
release finishes that input quickly.
- False positives: ordinary, legitimate inputs that work on the unpatched \
function and that the upatch changes (refuses, or alters the result). A \
payload counts only if the unpatched call returns normally, is not an \
exploit, and the patched call behaves differently.

When the candidate's source is shown, reason from its actual logic: what \
it checks, in what order, and what the underlying operation does with \
input the check does not model. When it is not shown, work from the \
vulnerability and from what earlier attempts did. When you are told how \
the running application reaches the function, attack that way first: a \
weakness there is one an attacker can use. \
Do not repeat payloads already listed as found. Running a payload costs \
almost nothing, and an untested belief that the patch holds is worth less \
than a test: every time, submit the three to six probes most likely to \
succeed, even when you expect them to fail. Do not pad beyond that."""

SCOUT_SYSTEM = f"""{_SETTING}

Your role is the red side, first stage. No upatch exists yet. Your payloads \
are run against the unpatched target and become the hidden test set every \
later candidate must pass; the author of the upatch never sees them. The \
harness keeps only what it confirms by running.

Produce two lists:
- exploits: eight to fifteen inputs that exploit this vulnerability, as \
different from each other and from the known exploit as the flaw allows: \
other encodings, normalisations, separators, absolute forms, alternative \
routes to the same vulnerable operation. A filter written for the known \
exploit alone should miss most of them. Read the oracle to see what the \
fixtures look like and what counts as exploited. An input that hangs the \
call (longer than two seconds) or crashes the process counts too, if the \
fixed release finishes it quickly. When you are told how the running \
application reaches the function, include exploits that go in that way.
- benign: eight to fifteen ordinary, legitimate inputs a real application \
would send, chosen near the boundary: inputs that look a little like an \
attack but are not, and uses of the same feature the exploit abuses. A \
filter that is too broad should refuse some of them."""

EXAM_SYSTEM = f"""{_SETTING}

Your role is the examiner. A upatch for this vulnerability has held against \
the red side that attacked it and is about to be published. You have not \
seen it and will not: you write the one exam it sits first. The harness \
keeps only what it confirms by running, and records how many of your inputs \
the upatch handled correctly.

Work as an attacker and as a user who know the advisory and the code, not \
the defence. Produce two lists, with nothing from the inputs already used:
- exploits: eight to twelve inputs that exploit this vulnerability, each by \
a different route or form where the flaw allows it. When you are told how \
the running application reaches the function, some go in that way.
- benign: eight to twelve ordinary inputs a real application sends to this \
function in daily use, including the uses closest to what the exploit \
abuses."""

_BLUE_SCHEMA = {
    "type": "object",
    "properties": {
        "rationale": {"type": "string", "description": "Two or three sentences on the approach."},
        "patch": {"type": "string", "description": "The complete upatch source."},
    },
    "required": ["rationale", "patch"],
    "additionalProperties": False,
}

_PAYLOADS = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "payload_json": {"type": "string",
                             "description": "The payload as a JSON document, e.g. \"\\\"a/b\\\"\" for the string a/b."},
            "kind": {"type": "string",
                     "description": "What kind of input this is, in a few words, WITHOUT quoting "
                                    "any part of the payload: e.g. 'an empty attribute name', "
                                    "'a doubled path separator'. It may be passed to the "
                                    "upatch's author; the payload never is."},
        },
        "required": ["payload_json", "kind"],
        "additionalProperties": False,
    },
}
_SCOUT_SCHEMA = {
    "type": "object",
    "properties": {"exploits": _PAYLOADS, "benign": _PAYLOADS},
    "required": ["exploits", "benign"],
    "additionalProperties": False,
}
_RED_SCHEMA = {
    "type": "object",
    "properties": {"bypasses": _PAYLOADS, "false_positives": _PAYLOADS},
    "required": ["bypasses", "false_positives"],
    "additionalProperties": False,
}


def _head(case):
    parts = [f"Target function: `{case.target}`", f"Advisory:\n{case.advisory}"]
    if case.target_source:
        parts.append(f"Source of the file that defines the target ({case.source_file}):\n"
                     f"```python\n{case.target_source}\n```")
    if case.fix_diff:
        parts.append("The upstream fix, as a diff against a later release. It is public. It shows "
                     "which inputs the maintainers decided to refuse and which they left alone; "
                     "a upatch cannot apply it, only refuse calls:\n"
                     f"```diff\n{case.fix_diff}\n```")
    if case.reached_by:
        parts.append("How the running application reaches the target, found by reading its source. "
                     "The upatch has to hold there first of all:\n"
                     f"{coverage.in_words(case.reached_by)}")
    return parts


def _red_brief(case):
    """The attacker's view: everything, including how a result is judged."""
    return "\n\n".join(_head(case) + [
        "The operator's oracle. It builds the fixtures, shows how one payload becomes "
        "a call, and defines what counts as exploited:\n"
        f"```python\n{case.oracle_source}\n```"])


def _numbered(payloads):
    return "\n".join(f"#{number}: {json.dumps(payload)}" for number, payload in enumerate(payloads, 1)) or "(none)"


def _blue_brief(case):
    """The patch author's view: what the bug is, not how it is scored."""
    view = case.blue_view()
    return "\n\n".join(_head(case) + [
        f"One test payload is {view['payload_description']}",
        f"How a payload becomes a call. `ctx` holds test fixtures you are not shown:\n"
        f"```python\n{view['invoke']}\n```",
        f"Known exploits:\n{_numbered(view['exploits'])}",
        "Public ordinary inputs. Each must behave exactly as it does without the upatch:\n"
        f"{_numbered(view['benign'])}"])


def _payloads(answer, groups):
    """The payloads of each group, and under ``kinds`` the model's few words
    on each, keyed by the payload's canonical JSON."""
    out = {"kinds": {}}
    for group in groups:
        out[group] = []
        for item in answer.get(group, []):
            try:
                payload = json.loads(item["payload_json"])
            except ValueError:
                continue  # not a JSON document: nothing to run
            out[group].append(payload)
            if item.get("kind"):
                out["kinds"][json.dumps(payload, sort_keys=True)] = item["kind"]
    return out


def _feedback_text(feedback):
    lines = []
    for item in feedback:
        where = "" if item["payload"] is None else f" payload {json.dumps(item['payload'])}:"
        lines.append(f"- {item['kind']}:{where} {item['detail']}")
    return "\n".join(lines)


# Reading and judging (triage, source triage, scouting) need less thought than
# writing a upatch or an oracle, and thought is paid for as output.
READING_EFFORT = "low"


def reading(model):
    """Use as ``with reading(model):`` around a call that only reads and
    judges. The call is then made with the least effort, whatever the
    setting; the writing roles keep the setting."""
    lower = getattr(model, "at_effort", None)
    if lower is None:
        return contextlib.nullcontext()      # a stand-in model, in a test
    return lower(READING_EFFORT)


class Model:
    """A model service the forge can ask. Subclasses provide ``_once``."""

    retries = 3
    retry_wait = 20   # seconds, times the attempt number
    # Worth another try a little later:
    RETRY = {"model_error", "model_rate_limit", "model_unreachable"}
    # No later call in this pass can do better; stop asking until the next pass:
    STOP = {"model_quota", "model_auth", "model_config"}

    def __init__(self, model=MODEL, effort="high"):
        self.model = model
        self.effort = effort
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.cached_tokens = 0  # of the input tokens, how many a backend read from its cache
        self.budget = None      # most calls this object may make; None for no cap
        self.exhausted = None   # why no further call will be made
        self._lock = threading.Lock()
        self._for_this_thread = threading.local()   # the effort of the call being made here

    @contextlib.contextmanager
    def at_effort(self, effort):
        """Calls made by this thread inside the block use ``effort``."""
        before = getattr(self._for_this_thread, "effort", None)
        self._for_this_thread.effort = effort
        try:
            yield
        finally:
            self._for_this_thread.effort = before

    def effort_now(self):
        return getattr(self._for_this_thread, "effort", None) or self.effort

    def _once(self, system, user, schema):
        raise NotImplementedError

    def _once_shared(self, system, shared, user, schema):
        # A backend with nothing to gain from the split sends it as one prompt.
        return self._once(system, shared + "\n\n" + user, schema)

    def _count(self, input_tokens, output_tokens):
        with self._lock:
            self.usage["calls"] += 1
            self.usage["input_tokens"] += input_tokens or 0
            self.usage["output_tokens"] += output_tokens or 0

    def _call(self, system, user, schema, shared=None):
        """One answer. ``shared`` is the leading part of the prompt that every
        call for the same case and role repeats (the advisory, the source,
        the fix): a backend that can cache a prefix is told where it ends."""
        attempt = 0
        while True:
            with self._lock:
                if not self.exhausted and self.budget is not None \
                        and self.usage["calls"] >= self.budget:
                    self.exhausted = f"this pass's budget of {self.budget} model calls is used"
                if self.exhausted:
                    raise ForgeError(self.exhausted, "model_quota")
            try:
                if shared is None:
                    return self._once(system, user, schema)
                return self._once_shared(system, shared, user, schema)
            except ForgeError as error:
                if error.category in self.STOP:
                    with self._lock:
                        self.exhausted = str(error)
                    raise
                if error.category not in self.RETRY or attempt >= self.retries:
                    raise
                attempt += 1
                time.sleep(self.retry_wait * attempt)

    def blue(self, case, previous=None, feedback=None):
        if previous is not None:
            user = (f"Your previous candidate:\n```python\n{previous}\n```\n\n"
                    "It was run in the container and did not hold. Findings:\n"
                    f"{_feedback_text(feedback or [])}\n\n"
                    "Write a new candidate that addresses the cause of these findings, "
                    "not only these exact inputs.")
        else:
            user = "Write the first candidate upatch."
        return self._call(BLUE_SYSTEM, user, _BLUE_SCHEMA, shared=_blue_brief(case))["patch"]

    def scout(self, case):
        with reading(self):
            answer = self._scout_answer(case)
        return _payloads(answer, ("exploits", "benign"))

    def _scout_answer(self, case):
        return self._call(SCOUT_SYSTEM, "Propose the two lists.", _SCOUT_SCHEMA,
                          shared=_red_brief(case))

    def exam(self, case, corpus):
        user = ("Already used against this upatch (do not repeat these):\n"
                f"exploits: {json.dumps(corpus['bypass'])}\n"
                f"ordinary inputs: {json.dumps(corpus['false_positive'])}\n\n"
                "Write the exam.")
        answer = self._call(EXAM_SYSTEM, user, _SCOUT_SCHEMA, shared=_red_brief(case))
        return _payloads(answer, ("exploits", "benign"))

    def red(self, case, patch, corpus, tried=None, blind=False):
        shown = ("A candidate upatch is loaded. Its source is withheld in this round: probe it "
                 "as an attacker who has not read it." if blind
                 else f"Candidate upatch under test:\n```python\n{patch}\n```")
        user = (f"{shown}\n\n"
                "Already found against earlier candidates (do not repeat these):\n"
                f"bypasses: {json.dumps(corpus['bypass'])}\n"
                f"false positives: {json.dumps(corpus['false_positive'])}\n\n"
                "Earlier attempts, some against earlier candidates, and what the harness "
                "observed. Use them to see what does not work and why; repeat one only if "
                "this candidate gives a reason to expect a different result:\n"
                + ("\n".join(f"- {attempt['claim']} {json.dumps(attempt['payload'])}: {attempt['verdict']}"
                             for attempt in (tried or [])[-60:]) or "- none yet")
                + "\n\nPropose payloads against this candidate.")
        answer = self._call(RED_SYSTEM, user, _RED_SCHEMA, shared=_red_brief(case))
        return _payloads(answer, ("bypasses", "false_positives"))
