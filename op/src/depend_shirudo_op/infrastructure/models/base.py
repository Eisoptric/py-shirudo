"""What every model backend shares: the user messages, the answer schemas, and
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

from depend_shirudo_op.domain import coverage
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.models import prompts

MODEL = "claude-opus-5-5"   # the default when a backend is not told another

_BLUE_SCHEMA = {
    "type": "object",
    "properties": {
        "rationale": {"type": "string", "description": "Two or three sentences on the approach."},
        "patch": {"type": "string", "description": "The complete upatch source."},
    },
    "required": ["rationale", "patch"],
    "additionalProperties": False,
}

# The same, with inputs of its own that the author wants to see run.
_IMPROVE_SCHEMA = {
    "type": "object",
    "properties": dict(_BLUE_SCHEMA["properties"], inputs_json={
        "type": "array", "items": {"type": "string"},
        "description": "Up to ten payloads of your own, each as a JSON document. They are run "
                       "without and with this candidate, and if it fails you see what happened."}),
    "required": ["rationale", "patch", "inputs_json"],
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


def _fence(case, code):
    return f"```{getattr(case, 'language', 'python')}\n{code}\n```"


def _head(case):
    parts = [f"Target function: `{case.target}`", f"Advisory:\n{case.advisory}"]
    if case.target_source:
        parts.append(f"Source of the file that defines the target ({case.source_file}):\n"
                     + _fence(case, case.target_source))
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


def _improve_text(case, handover):
    parts = []
    if handover["best"]:
        parts.append("The best candidate so far. Start from it:\n" + _fence(case, handover["best"]))
        parts.append("What it still gets wrong:\n" + _feedback_text(handover["findings"]))
    if handover["rejected"]:
        lead = ("Your last candidate was not kept" if handover["best"]
                else "Your last candidate did not hold")
        parts.append(f"{lead}:\n" + _fence(case, handover["rejected"]) + "\nBecause:\n"
                     + _feedback_text(handover["why_rejected"]))
    if handover["own_inputs"]:
        parts.append("The inputs you asked to have run with your last candidate:\n" + "\n".join(
            f"- {json.dumps(row['input'])}: without the upatch {row['without']}; "
            f"with it {row['with']}" for row in handover["own_inputs"]))
    if handover["changed_answers"]:
        parts.append("Your last candidate beside the original on the public ordinary inputs, "
                     "answer by answer: " + ", ".join(
                         f"{count} {verdict.replace('_', ' ')}"
                         for verdict, count in sorted(handover["changed_answers"].items())))
    if handover["history"]:
        parts.append("All candidates so far:\n" + "\n".join(
            f"- {line}" for line in handover["history"]))
    parts.append(
        "A candidate is kept only if it mends something and breaks nothing that the best one "
        "gets right." if handover["best"] else "No candidate has been run yet.")
    if handover["stuck"]:
        parts.append("Several candidates in a row have not got further. Repeating the same idea "
                     "with another threshold will not help: decide on another property of the "
                     "input, or at another point of the function, and keep what already holds.")
    parts.append("Write the next candidate.")
    return "\n\n".join(parts)


def _wanted_text(wanted):
    """What a round has to bring to count, and what was already thrown at
    this very candidate."""
    if not wanted:
        return ""
    used = [attempt["payload"] for attempt in wanted["on_this_candidate"]]
    return (f"\n\nThis round counts only with at least {wanted['exploits']} exploits that work on "
            f"the unpatched function and {wanted['ordinary']} ordinary inputs that return "
            "normally there, none of them used on this candidate before. The harness checks "
            f"both. Used on this candidate: {json.dumps(used)}")


# Reading and judging (triage, source triage, scouting) need less thought than
# writing a upatch or an oracle, and thought is paid for as output.
READING_EFFORT = "low"


def system_prompt(model, role, text):
    """The system prompt of a role whose text lives beside the code that reads
    its answers, as the model's version of the prompts has it."""
    changes = getattr(getattr(model, "prompts", None), "AMENDED", {}).get(role)
    return prompts.v2.amend(text, changes) if changes else text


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
        self.prompts = prompts.named(prompts.DEFAULT)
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
        return self._call(self.prompts.BLUE_SYSTEM, user, _BLUE_SCHEMA, shared=_blue_brief(case))["patch"]

    def improve(self, case, handover=None):
        """The blue side's turn in the loop that keeps the best candidate.
        ``handover`` is ``KeepBest._handover``; None for the first candidate.
        Returns ``{"patch", "inputs"}``."""
        user = _improve_text(case, handover) if handover else "Write the first candidate upatch."
        answer = self._call(self.prompts.BLUE_SYSTEM, user, _IMPROVE_SCHEMA,
                            shared=_blue_brief(case))
        inputs = []
        for text in answer.get("inputs_json") or []:
            try:
                inputs.append(json.loads(text))
            except ValueError:
                continue  # not a JSON document: nothing to run
        return {"patch": answer["patch"], "inputs": inputs}

    def scout(self, case):
        with reading(self):
            answer = self._scout_answer(case)
        return _payloads(answer, ("exploits", "benign"))

    def _scout_answer(self, case):
        return self._call(self.prompts.SCOUT_SYSTEM, "Propose the two lists.", _SCOUT_SCHEMA,
                          shared=_red_brief(case))

    def exam(self, case, corpus):
        user = ("Already used against this upatch (do not repeat these):\n"
                f"exploits: {json.dumps(corpus['bypass'])}\n"
                f"ordinary inputs: {json.dumps(corpus['false_positive'])}\n\n"
                "Write the exam.")
        answer = self._call(prompts.v1.EXAM_SYSTEM, user, _SCOUT_SCHEMA, shared=_red_brief(case))
        return _payloads(answer, ("exploits", "benign"))

    def red(self, case, patch, corpus, tried=None, blind=False, wanted=None):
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
                + _wanted_text(wanted)
                + "\n\nPropose payloads against this candidate.")
        answer = self._call(self.prompts.RED_SYSTEM, user, _RED_SCHEMA, shared=_red_brief(case))
        return _payloads(answer, ("bypasses", "false_positives"))
