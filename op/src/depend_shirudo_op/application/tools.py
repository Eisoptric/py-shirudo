"""The shared tools at work, for one run of the forge (``domain/toolbox``).

Every use is written down: who, which tool, a digest of what it was given,
whether it worked, a few words and how long it took. Never the input itself,
so that the record can be read by anyone.

The program calls the tools at fixed points of a round. No model calls them
by itself yet: a model answers once, and may ask for inputs of its own to be
run in that answer.
"""

import hashlib
import json
import time

from depend_shirudo_op.domain import toolbox
from depend_shirudo_op.domain.feedback import history_for_blue
from depend_shirudo_op.domain.language import Rejected
from depend_shirudo_op.errors import ForgeError


def quiet(entry):
    pass


class Tools:
    def __init__(self, case, language, runner, ledger, vault, hints, attempts,
                 note=quiet):
        """``hints`` gives the words on each input that may be passed on,
        ``attempts`` the red side's attempts so far. ``note`` is told each
        use of a tool."""
        self.case = case
        self.language = language
        self.runner = runner
        self.ledger = ledger
        self.vault = vault
        self.hints = hints
        self.attempts = attempts
        self.note = note

    def use(self, role, tool, **given):
        toolbox.permit(role, tool)
        started = time.monotonic()
        entry = {"role": role, "tool": tool, "given": _digest(given), "ok": False}
        try:
            result, entry["said"] = getattr(self, "_" + tool)(role, **given)
            entry["ok"] = True
            if role == toolbox.BLUE:
                self.vault.check(result)
            return result
        except ForgeError as error:
            entry.update(ok=False, said=error.category)
            raise
        finally:
            entry["seconds"] = round(time.monotonic() - started, 3)
            self.note(entry)

    # -- the tools: each returns its answer, and a few words for the record -----

    def _check_patch(self, role, source):
        try:
            self.language.check(source)
        except Rejected as error:
            return {"accepted": False, "why": str(error)}, "rejected"
        form = self.language.form(source)
        return {"accepted": True, "form": form}, form["form"]

    def _run_inputs(self, role, source, groups):
        """The blue side names inputs of its own and hears what happened. The
        red side reads the oracle anyway and gets the rows as they are."""
        if role == toolbox.RED:
            result = self.runner.run(self.case, source, groups)
            return result, f"{sum(map(len, groups.values()))} input(s)"
        inputs = groups["own"][:toolbox.MOST_INPUTS]
        self.vault.shown(inputs)
        result = self.runner.run(self.case, source, {"own": inputs})
        if result["install_error"]:
            return [], "does not install"
        rows = [{"input": number, "without": toolbox.as_blue_sees(row["original"]),
                 "with": toolbox.as_blue_sees(row["patched"])}
                for number, row in enumerate(result["groups"]["own"], 1)]
        return rows, f"{len(rows)} input(s)"

    def _compare_calls(self, role, source):
        """On the ordinary inputs the blue side was shown, and only those."""
        result = self.runner.run(self.case, source, {"benign": self.case.lists()["benign"]},
                                 compare=True)
        calls = (result.get("comparison") or {}).get("calls") or {}
        return calls, ", ".join(f"{count} {verdict}" for verdict, count in sorted(calls.items()))

    def _history(self, role):
        if role == toolbox.RED:
            attempts = self.attempts()
            return attempts, f"{len(attempts)} attempt(s)"
        lines = history_for_blue(self.ledger.history, self.hints())
        return lines, f"{len(lines)} candidate(s)"


def _digest(given):
    text = json.dumps(given, sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()[:16]
