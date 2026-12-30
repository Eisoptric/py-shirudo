"""Notices: when one is written, and how it reaches a webhook. Every webhook here is on loopback."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from publishing import add_upatch
from depend_shirudo_op.application import anomalies, notices, promote, publish
from depend_shirudo_op.application.options import Options
from depend_shirudo_op.infrastructure import webhook

GUARD = "def plain(x):\n    if x < 0:\n        raise Blocked('secret input')\n    return original(x)\n"


@pytest.fixture
def hook():
    """A webhook that answers with the next of ``answers`` (200 when none is left)."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            status = answers.pop(0) if answers else 200
            self.send_response(status)
            if status == 302:
                self.send_header("Location", f"http://127.0.0.1:{server.server_port}/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    got, answers = [], []
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.got, server.answers = got, answers
    server.url = f"http://127.0.0.1:{server.server_port}/hook?key=private"
    yield server
    server.shutdown()
    server.server_close()


class Lab:
    def __init__(self, tmp_path, url=None):
        self.args = Options(work=str(tmp_path / "work"), tree=str(tmp_path / "tree"),
                            inventory=[str(tmp_path / "inv")], promote_after=0, promote_calls=1,
                            notify_url=url)
        (tmp_path / "inv").mkdir()
        self.inv = tmp_path / "inv"
        self.lines = []

    def publish(self, mode):
        add_upatch(self.args.tree, "neg", "targets:plain", GUARD, mode=mode, fixes=["CVE-1"])
        self.upatch = publish.load_tree(self.args.tree, None).desired()["neg"]

    def report(self, name="a", started=1.0, not_loaded=(), tripped=None, **counts):
        loaded = [{"id": "neg", "payload_sha256": self.upatch.payload_sha256,
                   "mode": self.upatch.mode, **counts}] if counts else []
        (self.inv / f"{name}.json").write_text(json.dumps({
            "packages": [], "started": started, "upatches": {"loaded": loaded, "not_loaded": [
                {"id": "neg", "payload_sha256": self.upatch.payload_sha256, "category": category}
                for category in not_loaded] + ([{
                    "id": "neg", "payload_sha256": self.upatch.payload_sha256, "mode": tripped,
                    "category": "breaker_tripped", "calls": 20, "faults": 3}] if tripped else [])}}))

    def check(self):
        anomalies.check(self.args, self.lines.append)
        return "neg" in publish.load_tree(self.args.tree, None).desired()

    def kinds(self):
        return [notice["kind"] for notice in notices.load(self.args.work)]


def test_a_hold_is_told_once(tmp_path):
    lab = Lab(tmp_path)
    lab.publish("observe")
    lab.report(calls=5, hits=2, faults=1)
    for _ in range(3):
        promote.promote_soaked(lab.args, lab.lines.append, quiet=True)
    (notice,) = notices.load(lab.args.work)
    assert notice["kind"] == "held" and notice["facts"] == {"hits": 2, "faults": 1}
    assert not notice["send"]                      # there is no webhook


def test_a_upatch_that_broke_while_observed_is_told_once(tmp_path):
    lab = Lab(tmp_path)
    lab.publish("observe")
    lab.report("a", not_loaded=["breaker_tripped"])
    lab.report("b", calls=5, hits=0, faults=0)
    for _ in range(3):
        promote.promote_soaked(lab.args, lab.lines.append)
    assert lab.kinds() == ["broken"]


def test_refusals_are_told_at_every_tenfold_and_change_nothing(tmp_path):
    lab = Lab(tmp_path)
    lab.publish("enforce")
    told = []
    for hits in (0, 1, 2, 9, 10, 99, 100, 100_000, 100_001):
        lab.report(calls=200_000, hits=hits, faults=0)
        anomalies.check(lab.args, lab.lines.append)
        told.append(len(lab.kinds()))
    assert told == [0, 1, 1, 1, 2, 2, 3, 4, 4] and set(lab.kinds()) == {"refusing"}
    assert publish.load_tree(lab.args.tree, None).desired()["neg"].mode == "enforce"


def test_a_notice_reaches_the_webhook_once_and_holds_nothing_from_a_request(tmp_path, hook):
    lab = Lab(tmp_path, hook.url)
    lab.publish("enforce")
    lab.report(calls=9, hits=3, faults=0)
    anomalies.check(lab.args, lab.lines.append)
    for _ in range(3):
        notices.deliver(lab.args, lab.lines.append)
    (got,) = hook.got
    assert got["event"] == "refusing" and got["upatch"] == "neg" and got["facts"] == {"hits": 3, "calls": 9, "faults": 0}
    assert "refused 3 of 9" in got["text"] and "secret" not in json.dumps(got)
    assert notices.load(lab.args.work)[0]["sent"]


def test_a_notice_is_tried_again_and_the_url_is_not_written_anywhere(tmp_path, hook, monkeypatch):
    lab = Lab(tmp_path, hook.url)
    hook.answers += [500, 302]                      # a redirect is not followed
    now = [1000.0]
    monkeypatch.setattr(notices.time, "time", lambda: now[0])
    notices.add(lab.args, "held", "text")
    notices.deliver(lab.args, lab.lines.append)
    notices.deliver(lab.args, lab.lines.append)
    assert len(hook.got) == 1                       # not again at once
    for _ in range(3):
        now[0] += 100
        notices.deliver(lab.args, lab.lines.append)
    assert len(hook.got) == 3 and notices.load(lab.args.work)[0]["sent"]
    kept = json.dumps(notices.load(lab.args.work)) + "".join(lab.lines)
    assert "private" not in kept and "HTTP 500" in "".join(lab.lines)


def test_it_gives_up_after_ten_tries(tmp_path, monkeypatch):
    lab = Lab(tmp_path, "http://127.0.0.1:9/nobody")
    tried = []
    monkeypatch.setattr(webhook, "post", lambda url, body: tried.append(1) or "refused")
    now = [1000.0]
    monkeypatch.setattr(notices.time, "time", lambda: now[0])
    notices.add(lab.args, "held", "text")
    for _ in range(50):
        notices.deliver(lab.args, lab.lines.append)
        now[0] += 4000
    assert len(tried) == notices.TRIES and "given up" in lab.lines[-1]
    view = notices.public_view(notices.load(lab.args.work)[0])
    assert view["exhausted"] and "once" not in view and "next" not in view


def test_old_notices_are_not_sent_when_a_webhook_is_set_later(tmp_path, hook):
    lab = Lab(tmp_path)
    notices.add(lab.args, "held", "before")
    lab.args.notify_url = hook.url
    notices.add(lab.args, "held", "after")
    notices.deliver(lab.args, lab.lines.append)
    assert [got["text"] for got in hook.got] == ["after"]


def test_only_the_last_notices_are_kept(tmp_path):
    lab = Lab(tmp_path)
    for number in range(notices.KEPT + 5):
        notices.add(lab.args, "held", str(number))
    kept = notices.load(lab.args.work)
    assert len(kept) == notices.KEPT and kept[-1]["id"] == notices.KEPT + 5


@pytest.mark.parametrize("url", ["http://example.invalid/x", "ftp://127.0.0.1/", "https://u:p@example.invalid/",
                                 "https://example.invalid/a b", "https://example.invalid/?a#b", "x"])
def test_a_webhook_url_needs_tls_and_no_credentials(url):
    with pytest.raises(ValueError):
        webhook.check(url)


# -- withdrawing one that does not work ---------------------------------------

def test_a_upatch_that_broke_in_half_of_the_processes_is_withdrawn_for_good(tmp_path, hook):
    lab = Lab(tmp_path, hook.url)
    lab.publish("enforce")
    for name in "bcd":
        lab.report(name, calls=50, hits=0, faults=0)
    lab.report("a", tripped="enforce")
    assert lab.check() and lab.kinds() == ["failing"]            # 1 of 4: the others keep it
    lab.report("b", tripped="enforce")
    assert not lab.check() and lab.kinds() == ["failing", "withdrawn"]
    assert notices.load(lab.args.work)[-1]["facts"] == {"processes": 2, "of": 4, "calls": 40, "faults": 6}
    assert not lab.check() and lab.kinds() == ["failing", "withdrawn"]
    notices.deliver(lab.args, lab.lines.append)
    assert [got["event"] for got in hook.got] == ["failing", "withdrawn"]


def test_processes_that_stopped_reporting_do_not_keep_a_broken_upatch(tmp_path):
    import os
    lab = Lab(tmp_path)
    lab.publish("enforce")
    for name in "bcd":
        lab.report(name, calls=50, hits=0, faults=0)
        os.utime(lab.inv / f"{name}.json", (1, 1))
    lab.report("a", tripped="enforce")
    assert not lab.check()


def test_no_number_of_refusals_or_few_faults_withdraws(tmp_path):
    lab = Lab(tmp_path)
    lab.publish("enforce")
    lab.report("a", calls=1000, hits=1000, faults=0)
    lab.report("b", calls=1000, hits=0, faults=20)
    assert lab.check() and sorted(lab.kinds()) == ["faults", "refusing"]


def test_a_trip_from_before_a_person_enforced_it_is_not_news(tmp_path):
    lab = Lab(tmp_path)
    lab.publish("observe")
    lab.report("a", tripped="observe")
    anomalies.enforced(lab.args, lab.upatch)
    tree = publish.load_tree(lab.args.tree, None)
    publish.enforce(tree, lab.upatch)
    publish.publish(lab.args.tree, tree)
    assert lab.check() and lab.kinds() == []
    lab.report("a", started=2.0, tripped="enforce")              # it restarted, and broke again
    assert not lab.check()


def test_a_trip_of_an_older_target_does_not_withdraw(tmp_path):
    """Its breaker takes three failures for enough, whatever else was called."""
    lab = Lab(tmp_path)
    lab.publish("enforce")
    lab.report("a", not_loaded=["breaker_tripped"])
    assert lab.check()


def test_a_copy_that_failed_is_made_again(tmp_path, monkeypatch):
    lab = Lab(tmp_path)
    works = []
    monkeypatch.setattr(publish, "AFTER_PUBLISH", [lambda directory: bool(works)])
    monkeypatch.setattr(publish, "NOT_COPIED", set())
    lab.publish("enforce")
    assert publish.NOT_COPIED == {lab.args.tree}
    publish.copy_again()
    assert publish.NOT_COPIED == {lab.args.tree}
    works.append(1)
    publish.copy_again()
    assert publish.NOT_COPIED == set()


def test_the_copy_command_says_whether_it_worked(tmp_path):
    lines = []
    assert publish.command_hook("/usr/bin/false {dir}", lines.append)("x") is False
    assert publish.command_hook("/no/such/command", lines.append)("x") is False
    assert publish.command_hook("/usr/bin/true", lines.append)("x") is True


def test_the_last_observer_tripping_still_warns_and_holds_after_restart(tmp_path):
    lab = Lab(tmp_path)
    lab.publish("observe")
    lab.report(tripped="observe")
    for _ in range(2):
        promote.promote_soaked(lab.args, lab.lines.append)
    assert lab.kinds() == ["broken"]
    lab.report(started=2.0, calls=1000)
    promote.promote_soaked(lab.args, lab.lines.append)
    assert publish.load_tree(lab.args.tree, None).desired()["neg"].mode == "observe"
    assert promote.holds(lab.args.work)["neg"]["held"]["faults"] == 3


def test_expired_trip_is_not_counted_against_a_healthy_process(tmp_path):
    import os

    lab = Lab(tmp_path)
    lab.publish("enforce")
    lab.report("old", tripped="enforce")
    os.utime(lab.inv / "old.json", (1, 1))
    lab.report("active", calls=1000)
    assert lab.check()
    assert lab.kinds() == []
