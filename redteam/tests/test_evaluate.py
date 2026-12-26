from types import SimpleNamespace

from pyshirudo_redteam.application.external_attacks import ExternalAttack
from pyshirudo_redteam.domain.external import ExternalResult, GOT_THROUGH, GUARDED_UNKNOWN, account
from pyshirudo_redteam.interface.evaluate import box_summary, chain_summary


def test_summary_excludes_missing_guarded_results_from_non_reproduction_count():
    rows = [
        dict(package="sample", outcome="got through", upatch_mode="enforce"),
        dict(package="sample", outcome="stopped", upatch_mode="enforce", guarded_evidence=""),
        dict(package="sample", outcome="stopped", upatch_mode="enforce",
             guarded_evidence="the script gave no result: timeout"),
        dict(package="sample", outcome="stopped", upatch_mode=None, guarded_evidence="different result"),
        dict(package="sample", outcome="error"),
        dict(package="application", outcome="got through"),
    ]

    assert box_summary(rows) == ("2/4", "1/3", 1, 1)


def test_missing_guarded_result_is_reported_without_crediting_a_stop():
    runner = SimpleNamespace(_run=lambda *_args: (None, "timed out"))
    copies = SimpleNamespace(guarded="guarded", guarded_log=lambda: "",
                             refusals_since=lambda _log: [])
    result = ExternalResult("sample", "sample", upatch_mode="enforce")
    ExternalAttack._run_against_guarded(runner, result, copies, "unused", None)

    totals = account([result])
    assert result.outcome == GUARDED_UNKNOWN
    assert (totals.working, totals.enforced, totals.guarded_unknown) == (1, 1, 1)
    assert totals.stopped == totals.enforced_stopped == 0
    assert totals.got_through == []


def test_missing_guarded_chain_step_leaves_depth_undetermined():
    runner = SimpleNamespace(_at=lambda *_args: None, _chain_packages=lambda *_args: None)
    copies = SimpleNamespace(guarded="guarded", guarded_log=lambda: "",
                             attack=lambda *_args, **_kwargs: (None, "timed out"))
    steps = [{"script": "unused", "packages": []}]
    result = ExternalResult("sample", "sample", outcome=GOT_THROUGH, chain=steps)
    ExternalAttack._replay_on_guarded(runner, None, result, copies, steps, {})

    totals = account([result])
    assert result.chain_guarded is None
    assert totals.chains_unknown == 1 and totals.chains_broken == []
    assert chain_summary([result.to_dict()]) == (0, 0, 1)


def test_summary_counts_what_the_fixed_release_confirmed_apart():
    from pyshirudo_redteam.interface.evaluate import fixed_summary, summary

    rows = [
        dict(package="sample", outcome="stopped", upatch_mode="enforce", guarded_evidence="refused",
             on_fixed="not reproduced"),
        dict(package="sample", outcome="got through", upatch_mode="enforce", on_fixed="not reproduced"),
        dict(package="sample", outcome="stopped", upatch_mode=None, guarded_evidence="refused",
             on_fixed="no result"),
        dict(package="sample", outcome="also works on the fixed release", on_fixed="reproduced"),
        dict(package="sample", outcome="no exploit"),
        dict(package="application", outcome="got through"),
    ]
    # Two confirmed, one of them not reproduced on the guarded copy; one unchecked; one in no count.
    assert fixed_summary(rows) == ("1/2", "1/2", 1, 1)
    assert box_summary(rows) == ("2/3", "1/2", 0, 0)
    # A report made before cases were run against a fixed release says nothing about it.
    assert fixed_summary([dict(package="sample", outcome="stopped", guarded_evidence="x")]) is None
    report = {"packages": 1, "advisories": 5, "traffic": None,
              "boxes": {"black": {"results": rows}}}
    assert "經修正版確認的案例 1/2" in summary(report, "zh")
    assert "Confirmed against the fixed release 1/2" in summary(report, "en")
