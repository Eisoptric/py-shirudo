"""Do not measure twice what cannot have changed.

A candidate is judged beside the unpatched function, and each round used to
run the unpatched function on every payload again. It is the same code and
the same input: for a known exploit that hangs it, two seconds of waiting each,
every round. ``Originals`` stands in front of a runner and remembers.

Nothing is remembered of a call that ended oddly (it crashed once and not
again, or the oracle failed), and the forge tries an accepted candidate once
more with nothing remembered at all.
"""

from depend_shirudo_op.domain.outcome import crashed_once, payload_key


def _settled(outcome):
    return outcome["kind"] != "oracle_error" and not crashed_once(outcome)


class Originals:
    def __init__(self, runner):
        self.runner = runner
        self.known = {}         # (which release of which case, payload) -> outcome
        self.reused = 0         # calls that were not made again

    def __getattr__(self, name):
        return getattr(self.runner, name)

    @staticmethod
    def _key(case, payload):
        return (case.directory, tuple(getattr(case, "pythonpath", ())), payload_key(payload))

    def forget(self):
        self.known.clear()

    def _remember(self, case, result):
        for rows in (result.get("groups") or {}).values():
            for row in rows:
                if _settled(row["original"]):
                    self.known[self._key(case, row["payload"])] = row["original"]

    def run(self, case, source, payloads, patch_target=None, compare=False):
        """As the runner's own ``run``. Without a candidate, or to compare
        call by call, everything is run: those who ask want it run."""
        if compare or source is None or not getattr(self.runner, "reuses_originals", False):
            result = self.runner.run(case, source, payloads, **_said(patch_target, compare))
        else:
            originals = {group: [self.known.get(self._key(case, payload)) for payload in some]
                         for group, some in payloads.items()}
            self.reused += sum(outcome is not None for some in originals.values()
                               for outcome in some)
            result = self.runner.run(case, source, payloads, originals=originals,
                                     **_said(patch_target, compare))
        self._remember(case, result)
        return result

    def without_a_candidate(self, case, payloads):
        """What ``case`` does with each payload, unpatched: rows with
        ``payload`` and ``original``. Only what is not known yet is run."""
        missing = {group: [payload for payload in some
                           if self._key(case, payload) not in self.known]
                   for group, some in payloads.items()}
        fresh = {}
        if any(missing.values()):
            result = self.run(case, None, missing)
            for rows in result["groups"].values():
                for row in rows:
                    fresh[payload_key(row["payload"])] = row["original"]
        self.reused += sum(map(len, payloads.values())) - sum(map(len, missing.values()))
        return {"groups": {
            group: [{"payload": payload,
                     "original": fresh.get(payload_key(payload))
                     or self.known[self._key(case, payload)]} for payload in some]
            for group, some in payloads.items()}}


def _said(patch_target, compare):
    """Only what was asked for, so that a simple runner need not know the rest."""
    said = {}
    if patch_target is not None:
        said["patch_target"] = patch_target
    if compare:
        said["compare"] = True
    return said
