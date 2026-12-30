"""Deterministic v2 inventory, replay and hot-replacement evidence tests."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from depend_shirudo_op.application.adapter_reports import Reports

SCOPE = dict(service="payment", runtime="node", build_sha256="a"*64, target="product.label",
             generation=1, payload_sha256="b"*64)
PACKAGE = dict(ecosystem="npm", name="example", version="1.0")


def report(**fields):
    return dict(dict(SCOPE, schema=2, instance="worker", boot_id="A", seq=1,
                     mode="observe", calls=0, faults=0, would_block=0,
                     synthetic=False, packages=[PACKAGE]), **fields)


def ready(ledger, now=900, **fields):
    return ledger.ready(now=now, **dict(SCOPE, **fields))


def continuous(ledger, calls=300, **fields):
    for seq, now in enumerate(range(0, 900, 45), 1):
        ledger.accept(report(seq=seq, calls=calls, **fields), now)
    ledger.accept(report(seq=21, calls=calls, **fields), 899)


def test_both_thresholds_and_expiry(tmp_path):
    ledger = Reports(tmp_path)
    continuous(ledger, calls=299)
    assert not ready(ledger)
    ledger.accept(report(seq=22, calls=300), 899)
    assert not ready(ledger, 899)
    assert ready(ledger)
    assert not ready(ledger, 959)
    # Restarting the Operator preserves the last live observation.
    assert ready(Reports(tmp_path), 900)
    assert not ready(ledger, service="other")
    assert not ready(ledger, runtime="jvm")
    assert not ready(ledger, build_sha256="d"*64)
    assert not ready(ledger, target="other")
    assert not ready(ledger, generation=2)
    assert not ready(ledger, payload_sha256="c"*64)


@pytest.mark.parametrize("other", [
    {"service": "other"}, {"build_sha256": "c"*64},
    {"runtime": "jvm"}, {"target": "other"},
])
def test_never_add_counts_across_scopes(tmp_path, other):
    ledger = Reports(tmp_path)
    continuous(ledger, calls=150)
    continuous(ledger, calls=150, instance="second", **other)
    assert not ready(ledger)
    assert not ready(ledger, **other)


def test_replicas_share_only_distinct_real_calls(tmp_path):
    ledger = Reports(tmp_path)
    for seq, now in enumerate(range(0, 900, 45), 1):
        ledger.accept(report(seq=seq, calls=150), now)
        ledger.accept(report(seq=seq, calls=149, instance="second"), now)
    assert not ready(ledger)
    ledger.accept(report(seq=22, calls=150, instance="second"), 900)
    assert ready(ledger)
    assert ledger.summary("payment", 900)["calls"] == 300
    # The newer generation needs new evidence even if the payload is unchanged.
    ledger.accept(report(seq=22, generation=2, calls=1), 901)
    assert not ready(ledger, 902)
    assert not ready(ledger, 902, generation=2)
    assert ledger.summary("payment", 902)["generation"] is None
    assert ledger.summary("payment", 902)["calls"] == 1


def test_sequence_counter_and_generation_floors_survive_restart(tmp_path):
    ledger = Reports(tmp_path)
    ledger.accept(report(seq=8, calls=3, faults=1, would_block=1), 0)
    ledger = Reports(tmp_path)
    for changes in ({"seq": 8}, {"seq": 7}, {"calls": 2}, {"would_block": 0},
                    {"faults": 0}, {"mode": "enforce"}, {"payload_sha256": "d"*64}):
        doc = report(seq=9, calls=4, faults=1, would_block=1)
        doc.update(changes)
        with pytest.raises(ValueError):
            ledger.accept(doc, 1)
    assert ledger.summary("payment", 1)["calls"] == 3
    ledger.accept(report(generation=2, boot_id="B", calls=2), 2)
    for changes in ({"seq": 20, "generation": 3}, {"boot_id": "C"}):
        with pytest.raises(ValueError):
            ledger.accept(report(**changes), 3)
    assert ledger.summary("payment", 3)["calls"] == 2


@pytest.mark.parametrize("field", ["faults", "would_block"])
def test_error_keeps_a_durable_hold(tmp_path, field):
    ledger = Reports(tmp_path)
    ledger.accept(report(calls=1, **{field: 1}), 0)
    ledger.accept(report(boot_id="B"), 1)
    for i in range(1, 22):
        ledger.accept(report(boot_id="B", seq=i+1, calls=300), 45*i)
    ledger = Reports(tmp_path)
    assert ledger.summary("payment", 945)["held"]
    assert not ready(ledger, 945)
    ledger.accept(report(boot_id="B", seq=23, generation=2), 946)
    assert not ledger.summary("payment", 946)["held"]


def test_no_credit_from_disconnected_or_synthetic_traffic(tmp_path):
    ledger = Reports(tmp_path)
    ledger.accept(report(calls=300), 0)
    continuous(ledger, calls=800, synthetic=True, instance="probe")
    ledger.accept(report(seq=2, calls=900), 899)
    assert not ready(ledger)
    summary = ledger.summary("payment", 900)
    assert summary["calls"] == 0 and summary["online"] == 1
    with pytest.raises(ValueError):
        ledger.accept(report(instance="probe", seq=22, calls=800), 900)
    ledger.accept(report(seq=3, calls=901), 910)
    assert ledger.summary("payment", 910)["calls"] == 1


def test_synthetic_faults_do_not_hold_or_replace_a_real_observation(tmp_path):
    ledger = Reports(tmp_path)
    continuous(ledger)
    ledger.accept(report(generation=2, synthetic=True, boot_id="probe", faults=3), 900)
    assert ready(ledger)
    assert ledger.summary("payment", 900)["generation"] == 1


def test_restart_of_only_observer_restarts_clock(tmp_path):
    ledger = Reports(tmp_path)
    continuous(ledger)
    assert ready(ledger)
    ledger.accept(report(boot_id="restarted", calls=300), 900)
    assert not ready(ledger)
    with pytest.raises(ValueError):
        ledger.accept(report(seq=22, calls=300), 901)


def test_inventory_and_online_counts(tmp_path):
    ledger = Reports(tmp_path)
    assert ledger.summary("payment", 0)["mode"] == "off"
    ledger.accept(report(), 0)
    other = dict(PACKAGE, ecosystem="pypi")
    ledger.accept(report(instance="second", packages=[PACKAGE, other]), 5)
    assert ledger.summary("payment", 5)["packages"] == [PACKAGE, other]
    ledger.accept(report(instance="second", seq=2, generation=2, mode="off",
                         payload_sha256="e"*64), 6)
    s = ledger.summary("payment", 6)
    assert (s["instances"], s["online"], s["installed"], s["mode"]) == (2, 2, 1, "mixed")
    assert ledger.summary("payment", 60)["mode"] == "off"
    assert ledger.summary("payment", 66)["packages"] == []


@pytest.mark.parametrize("bad", [
    {"service": "../demo"}, {"schema": 2.0}, {"runtime": "unknown"}, {"calls": True},
    {"seq": -1}, {"generation": 0}, {"generation": 2**31}, {"synthetic": 0},
    {"build_sha256": "X"*64}, {"target": ""}, {"faults": -1}, {"packages": None},
    {"label": "unexpected"}, {"packages": [dict(PACKAGE, content="unexpected")]},
])
def test_validation_before_writing(tmp_path, bad):
    with pytest.raises(ValueError):
        Reports(tmp_path).accept(report(**bad), 0)
    assert not list(tmp_path.iterdir())


def test_parallel_reports_are_not_lost(tmp_path):
    ledger = Reports(tmp_path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = [pool.submit(ledger.accept, report(instance=f"worker-{i}", calls=1), 0)
                for i in range(24)]
        for job in jobs:
            job.result()
    s = Reports(tmp_path).summary("payment", 1)
    assert (s["calls"], s["online"]) == (24, 24)


def test_failed_write_never_advances_replay_floor(tmp_path, monkeypatch):
    ledger = Reports(tmp_path)
    ledger.accept(report(), 0)

    def fail(*_):
        raise OSError("storage unavailable")

    with monkeypatch.context() as m:
        m.setattr("depend_shirudo_op.application.adapter_reports.os.replace", fail)
        with pytest.raises(OSError):
            ledger.accept(report(seq=2, calls=2), 10)
    assert len(list(tmp_path.iterdir())) == 1
    assert ledger.summary("payment", 10)["calls"] == 0
    ledger.accept(report(seq=2, calls=2), 11)


def test_summary_never_implies_consensus_on_a_mixed_deployment(tmp_path):
    ledger = Reports(tmp_path)
    assert ledger.summary("payment", 0)["calls"] == 0
    ledger.accept(report(mode="enforce", faults=1, calls=1), 0)
    summary = ledger.summary("payment", 0)
    assert summary["held"]
    assert all(summary[key] == value for key, value in SCOPE.items() if key != "service")
    ledger.accept(report(instance="second", build_sha256="e"*64, payload_sha256="d"*64), 1)
    mixed = ledger.summary("payment", 2)
    assert mixed["build_sha256"] is None and mixed["payload_sha256"] is None
    assert mixed["calls"] is None
    assert mixed["mode"] == "mixed"
    assert mixed["installed"] == mixed["online"] == 2


def test_all_reconnecting_replicas_need_new_baselines(tmp_path):
    ledger = Reports(tmp_path)
    for worker in ("one", "two"):
        ledger.accept(report(instance=worker), 0)
    ledger.accept(report(instance="one", seq=2, calls=300), 120)
    ledger.accept(report(instance="two", seq=2, calls=300), 125)
    assert ledger.summary("payment", 126)["calls"] == 0
    ledger.accept(report(instance="two", seq=3, calls=303), 130)
    assert ledger.summary("payment", 131)["calls"] == 3
