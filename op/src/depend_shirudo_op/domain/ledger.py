"""Which candidate is the best so far, and what each later one did to it.

The forge used to hand the blue side its last candidate, good or bad, and the
findings of the last round. A candidate that mended one thing and broke
another was then the start of the next. Here the best one stays the start:

    a candidate that fails a check the best one passes never replaces it
    one that breaks nothing and mends something does

Everything is by payload. What was never tried on a candidate is unknown,
which is not the same as passed.
"""

from depend_shirudo_op.domain.judging import NEIGHBOUR_GROUP
from depend_shirudo_op.domain.outcome import payload_key

# After this many candidates in a row that did not become the best one, the
# blue side is asked for another approach.
STUCK_AFTER = 3


def check_of(group, payload):
    """A neighbour's call goes through another oracle, so the same payload is
    another check there."""
    return (group == NEIGHBOUR_GROUP, payload_key(payload))


class Standing:
    """A candidate with what is known of it."""

    def __init__(self, patch, failures, passed):
        self.patch = patch
        self.failures = failures            # as ``judging`` makes them
        self.failed = {check_of(failure["group"], failure["payload"]) for failure in failures}
        self.passed = set(passed) - self.failed

    def breaks(self, other):
        """Checks ``other`` passes and this one fails."""
        return self.failed & other.passed

    def mends(self, other):
        """Checks ``other`` fails and this one passes."""
        return self.passed & other.failed


class Ledger:
    def __init__(self):
        self.best = None
        self.history = []       # one entry per judged candidate, see ``judged``
        self.without_progress = 0

    @property
    def stuck(self):
        return self.without_progress >= STUCK_AFTER

    def judged(self, number, patch, failures, passed):
        """A candidate was tried on everything known. True if it is the best now."""
        this = Standing(patch, failures, passed)
        before = self.best
        broke = this.breaks(before) if before else set()
        mended = this.mends(before) if before else set()
        better = before is None or not broke and bool(mended)
        self.history.append({
            "round": number, "best": better, "failures": failures, "mended": len(mended),
            "broke": [failure for failure in failures
                      if check_of(failure["group"], failure["payload"]) in broke]})
        self._replace(this if better else None)
        return better

    def refused(self, number, why):
        """The gate or the install turned a candidate down: nothing was tried."""
        self.history.append({"round": number, "best": False, "refused": why})
        self._replace(None)

    def _replace(self, better):
        if better is None:
            self.without_progress += 1
        else:
            self.best = better
            self.without_progress = 0

    def broken(self, number, patch, failures, passed):
        """The red side broke a candidate that passed everything known. It is
        the best there is all the same, and what broke it is now known."""
        self._replace(Standing(patch, failures, passed))
        self.history.append({"round": number, "best": True, "failures": failures, "mended": 0,
                             "broke": [], "by_red": True})
