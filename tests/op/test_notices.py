"""Notices: when one is written, and how it reaches a webhook. Every webhook here is on loopback."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from publishing import add_upatch
from pyshirudo_op.application import anomalies, notices, promote, publish
from pyshirudo_op.application.options import Options
from pyshirudo_op.infrastructure import webhook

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

    def report(self, name="a", started=1.0, not_loaded=(), **counts):
        loaded = [{"id": "neg", "payload_sha256": self.upatch.payload_sha256,
                   "mode": self.upatch.mode, **counts}] if counts else []
        (self.inv / f"{name}.json").write_text(json.dumps({
            "packages": [], "started": started, "upatches": {"loaded": loaded, "not_loaded": [
                {"id": "neg", "payload_sha256": self.upatch.payload_sha256, "category": category}
                for category in not_loaded]}}))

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
    assert got["event"] == "refusing" and got["upatch"] == "neg" and got["facts"] == {"hits": 3, "calls": 9}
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
