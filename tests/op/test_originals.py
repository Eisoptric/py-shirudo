"""What is known of the unpatched target is not measured again."""

import types

from depend_shirudo_op.application.originals import Originals

CASE = types.SimpleNamespace(directory="/case", pythonpath=["site"])
FIXED = types.SimpleNamespace(directory="/case", pythonpath=["fixed"])


class Runner:
    reuses_originals = True

    def __init__(self, outcome=None):
        self.outcome = outcome or {"kind": "returned", "value": "1"}
        self.measured = []      # payloads whose original was really run

    def run(self, case, source, payloads, patch_target=None, compare=False, originals=None):
        groups = {}
        for group, some in payloads.items():
            given = (originals or {}).get(group) or [None] * len(some)
            self.measured += [payload for payload, one in zip(some, given, strict=True) if not one]
            groups[group] = [{"payload": payload, "original": one or dict(self.outcome),
                              "patched": {"kind": "blocked"}}
                             for payload, one in zip(some, given, strict=True)]
        return {"install_error": None, "groups": groups}


def test_a_second_candidate_reuses_what_the_first_one_measured():
    runner = Runner()
    kept = Originals(runner)
    first = kept.run(CASE, "candidate 1", {"exploits": ["a", "b"]})
    second = kept.run(CASE, "candidate 2", {"exploits": ["a", "b", "c"]})
    assert runner.measured == ["a", "b", "c"] and kept.reused == 2
    assert second["groups"]["exploits"][:2] == first["groups"]["exploits"]
    kept.forget()
    kept.run(CASE, "candidate 2", {"exploits": ["a"]})
    assert runner.measured == ["a", "b", "c", "a"]


def test_the_fixed_release_is_another_original():
    runner = Runner()
    kept = Originals(runner)
    kept.run(CASE, "candidate", {"exploits": ["a"]})
    for _ in range(2):
        rows = kept.without_a_candidate(FIXED, {"exploits": ["a"], "bypass": []})["groups"]
        assert rows == {"exploits": [{"payload": "a", "original": runner.outcome}], "bypass": []}
    assert runner.measured == ["a", "a"]


def test_a_call_that_ended_oddly_is_measured_every_time():
    for odd in ({"kind": "oracle_error"}, {"kind": "returned", "crashed_once": "signal 11"}):
        runner = Runner(odd)
        kept = Originals(runner)
        kept.run(CASE, "candidate", {"exploits": ["a"]})
        kept.run(CASE, "candidate", {"exploits": ["a"]})
        assert runner.measured == ["a", "a"] and kept.reused == 0


def test_a_comparison_and_a_run_without_a_candidate_measure_everything():
    runner = Runner()
    kept = Originals(runner)
    kept.run(CASE, "candidate", {"benign": ["a"]})
    kept.run(CASE, None, {"benign": ["a"]})
    kept.run(CASE, "candidate", {"benign": ["a"]}, compare=True)
    assert runner.measured == ["a", "a", "a"]
