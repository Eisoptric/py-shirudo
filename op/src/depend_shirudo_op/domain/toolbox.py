"""The tools the roles share, and who may use which.

The tools are the same code for everyone. What comes back differs: the blue
side never learns how a result is judged, so to it a call only returned,
raised, was refused or did not finish.
"""

BLUE = "blue"
RED = "red"

CHECK_PATCH = "check_patch"         # source -> does the gate take it, and its form
RUN_INPUTS = "run_inputs"           # inputs -> what the call does, without and with the candidate
COMPARE_CALLS = "compare_calls"     # inputs -> is the answer the original's, inside the program
HISTORY = "history"                 # -> what earlier candidates, or earlier attempts, came to

MAY_USE = {
    BLUE: frozenset((CHECK_PATCH, RUN_INPUTS, COMPARE_CALLS, HISTORY)),
    RED: frozenset((RUN_INPUTS, HISTORY)),
}

MOST_INPUTS = 10        # of its own that the blue side may have run on one candidate


class NotAllowed(Exception):
    """This role may not use this tool, or not in this way."""


def permit(role, tool):
    if tool not in MAY_USE.get(role, ()):
        raise NotAllowed(f"{role} may not use {tool}")


def as_blue_sees(outcome):
    """One outcome without a word on how it is judged."""
    said = {"returned": "returned", "raised": f"raised {outcome.get('detail')}",
            "timeout": "did not finish", "crashed": "crashed the process"}
    if outcome["kind"] == "blocked":
        return f"refused, seen as {outcome['as']}" if outcome.get("as") else "refused"
    return said.get(outcome["kind"], "could not be run")
