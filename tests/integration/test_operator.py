"""The operator service and a target talking to it over HTTP."""

import json
import os
import time
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import targets
from depend_shirudo.application.engine import Engine
from depend_shirudo.errors import UpatchBlocked
from depend_shirudo.infrastructure.report import Reporter
from depend_shirudo.infrastructure.source import HttpSource
from depend_shirudo_spec.trust import UnsignedVerifier
from depend_shirudo_op.application import promote
from depend_shirudo_op.infrastructure import json_files, models, reports
from publishing import add_upatch
from depend_shirudo_op.application.options import Options
from depend_shirudo_op.interface import service as server

GUARD = "def plain(x):\n    if x < 0:\n        raise Blocked('negative')\n    return original(x)\n"


@pytest.fixture
def op(tmp_path):
    args = Options(data=str(tmp_path / "op"), no_scan=True, unsigned=True, promote_after=600,
                   promote_calls=1)
    server.configure(args)
    operator = server.Operator(args.data, args)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.handler(operator))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    operator.url = f"http://127.0.0.1:{httpd.server_address[1]}"
    operator.tmp = tmp_path
    yield operator
    httpd.shutdown()


def publish(op, upatch_id="neg", mode="observe"):
    add_upatch(op.tree_dir, upatch_id, "targets:plain", GUARD, mode=mode)


def call(op, method, path, body=None, headers=None, *, admin=True):
    if admin and path.startswith("/api/"):
        headers = {"Authorization": "Bearer " + op.admin_token, **(headers or {})}
    request = urllib.request.Request(op.url + path, method=method, headers=headers or {},
                                     data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(request, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


@pytest.fixture
def engine(op):
    events = []
    reporter = Reporter(op.url, token=op.token, heartbeat=0)

    def emit(event, **fields):
        events.append(event)
        reporter.note(event, fields)

    e = Engine(HttpSource(op.url + "/tree"), UnsignedVerifier(), emit=emit)
    reporter.status = e.status
    e.reporter, e.seen = reporter, events
    yield e
    for inst in list(e.applied.values()):
        inst.revert()


def test_a_target_pulls_the_tree_over_http_and_reports_back(op, engine):
    assert engine.reconcile()["generation"] is None          # nothing published yet
    publish(op)
    assert engine.reconcile()["loaded"][0]["mode"] == "observe"
    assert targets.plain(-2) == -4                           # observed, not refused
    engine.reporter.write()

    state = call(op, "GET", "/api/state")[1]
    (target,) = state["targets"]
    assert target["online"] and target["upatches"][0]["hits"] == 1
    (row,) = state["tree"]["upatches"]
    assert (row["id"], row["mode"], row["loaded_on"], row["hits"]) == ("neg", "observe", 1, 1)
    assert [e["event"] for e in state["events"]][:2] == ["upatch_would_block", "upatch_loaded"]
    # The report is also what the scan reads as its inventory.
    files = os.listdir(op.inventory_dir)
    assert len(files) == 1 and "upatches" in json.load(open(os.path.join(op.inventory_dir, files[0])))

    # Sending the same events again does not repeat them.
    engine.reporter.write()
    assert len(call(op, "GET", "/api/state")[1]["events"]) == len(state["events"])


def test_the_dashboard_counts_down_only_once_a_target_has_the_upatch(op, engine):
    def shown():
        (row,) = call(op, "GET", "/api/state")[1]["tree"]["upatches"]
        return row["enforce_at"], row["enforces_by_itself"]

    publish(op)
    promote.promote_soaked(op.args, op.log)
    assert shown() == (None, True)
    engine.reconcile()
    engine.reporter.write()
    began = time.time()
    promote.promote_soaked(op.args, op.log)
    at, _ = shown()
    assert began + 600 <= at <= time.time() + 600
    op.args.promote_after = None
    assert shown() == (None, False)


def test_dashboard_promotes_and_withdraws(op, engine):
    publish(op)
    engine.reconcile()
    dashboard = {"X-Depend-Shirudo": "dashboard"}
    assert call(op, "POST", "/api/upatches/neg/promote")[0] == 403          # not from the dashboard
    assert call(op, "POST", "/api/upatches/neg/promote", headers=dashboard)[0] == 200
    assert engine.reconcile()["loaded"][0]["mode"] == "enforce"
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)
    assert call(op, "POST", "/api/upatches/neg/promote", headers=dashboard)[0] == 409
    assert call(op, "POST", "/api/upatches/neg/withdraw", headers=dashboard)[0] == 200
    assert engine.reconcile()["loaded"] == [] and targets.plain(-1) == -2
    assert call(op, "POST", "/api/upatches/nope/withdraw", headers=dashboard)[0] == 404


def test_the_dashboard_shows_a_hold_and_observes_again(op, engine):
    def row():
        return call(op, "GET", "/api/state")[1]["tree"]["upatches"][0]

    def check():
        engine.reconcile()
        engine.reporter.write()
        promote.promote_soaked(op.args, op.log, quiet=True)

    dashboard = {"X-Depend-Shirudo": "dashboard"}
    publish(op)
    op.args.promote_after = 0
    engine.reconcile()
    targets.plain(-1)                                                       # would be refused
    check()
    assert row()["mode"] == "observe" and row()["held"]["hits"] == 1 and row()["enforce_at"] is None
    assert call(op, "POST", "/api/upatches/neg/resume")[0] == 403           # not from the dashboard
    assert call(op, "POST", "/api/upatches/neg/resume", headers=dashboard)[0] == 200
    assert row()["held"] is None
    assert call(op, "POST", "/api/upatches/neg/resume", headers=dashboard)[0] == 409
    targets.plain(-1)
    check()
    assert row()["held"]["hits"] == 1                                      # one more: held again
    call(op, "POST", "/api/upatches/neg/resume", headers=dashboard)
    check()
    assert row()["mode"] == "observe" and row()["calls"] == 0                # nothing called since
    targets.plain(1)
    check()
    assert row()["mode"] == "enforce" and row()["held"] is None
    # A held upatch can also be enforced by a person at once.
    publish(op, "neg2")
    json_files.save(os.path.join(op.work, "held.json"), {"neg2": {
        "payload_sha256": row()["payload_sha256"], "held": {"since": 1.0, "hits": 2, "faults": 0}}})
    assert call(op, "POST", "/api/upatches/neg2/promote", headers=dashboard)[0] == 200


def test_reports_need_the_token_and_the_right_shape(op):
    good = {"host": "shop", "pid": 1, "packages": [], "started": 1.0}
    assert call(op, "POST", "/v1/reports", good)[0] == 401
    auth = {"Authorization": "Bearer " + op.token}
    assert call(op, "POST", "/v1/reports", good, auth)[0] == 200
    for bad in ({"host": "../x", "pid": 1, "packages": []}, {"host": "shop", "packages": []}, [1]):
        assert call(op, "POST", "/v1/reports", bad, auth)[0] == 400
    assert os.listdir(op.inventory_dir) == ["shop-1.json"]


def test_tree_endpoints_serve_only_what_is_published(op):
    assert call(op, "GET", "/tree/tree.json")[0] == 404
    publish(op)
    status, tree = call(op, "GET", "/tree/tree.json")
    digest = tree["operations"][0]["payload_sha256"]
    assert status == 200 and call(op, "GET", "/tree/tree.json.sig")[0] == 404      # unsigned in this test
    with urllib.request.urlopen(op.url + "/tree/blobs/" + digest + ".py") as r:
        assert r.read().decode() == GUARD
    assert call(op, "GET", "/tree/blobs/" + "0" * 64 + ".py")[0] == 404
    assert call(op, "GET", "/tree/blobs/..%2F..%2Fkeys")[0] == 400


def test_an_unreachable_operator_does_not_disturb_the_engine():
    events = []
    engine = Engine(HttpSource("http://127.0.0.1:9", timeout=0.2), UnsignedVerifier(),
                    emit=lambda event, **f: events.append((event, f.get("category"))))
    engine.reporters.append(Reporter("http://127.0.0.1:9", timeout=0.2))
    engine.reconcile()
    engine.reconcile()
    assert events == [("tree_refused", "source_error")]   # said once, and the process goes on
    assert targets.plain(2) == 4


# -- model settings and the OpenAI-compatible backend ------------------------

DASH = {"X-Depend-Shirudo": "dashboard"}


def test_settings_keep_the_key_and_never_return_it(op):
    assert call(op, "POST", "/api/settings", {"backend": "openai"})[0] == 403
    key = "sk-test-" + "a" * 30 + "WXYZ"
    status, answer = call(op, "POST", "/api/settings", {
        "backend": "openai", "endpoint": "http://127.0.0.1:1/v1/", "model": "some-model",
        "api_key": key}, DASH)
    assert status == 200
    public = answer["settings"]
    assert public["key_set"] and public["key_hint"] == "WXYZ" and "api_key" not in public
    assert public["endpoint"] == "http://127.0.0.1:1/v1"
    assert key not in json.dumps(call(op, "GET", "/api/state")[1])
    saved = os.path.join(op.data, "settings.json")
    assert oct(os.stat(saved).st_mode & 0o777) == "0o600" and key in open(saved).read()
    # The pipeline now uses them...
    assert (op.args.backend, op.args.endpoint, op.args.api_key) == ("openai", "http://127.0.0.1:1/v1", key)
    # ...a save without a key keeps the old one, and the key is not logged.
    call(op, "POST", "/api/settings", {"model": "other-model"}, DASH)
    assert op.settings()["api_key"] == key and op.args.model == "other-model"
    assert not any(key in line["line"] for line in op.log_lines)
    call(op, "POST", "/api/settings", {"clear_key": True}, DASH)
    assert op.settings()["api_key"] == ""
    for bad in ({"backend": "nope"}, {"backend": "openai", "endpoint": "ftp://x"},
                {"model": "a b"}, {"api_key": "has space"}):
        assert call(op, "POST", "/api/settings", bad, DASH)[0] == 400


class FakeOpenAI:
    """A chat completions server that only understands some response formats."""

    def __init__(self, accepts, answer='{"ok": true}', status=200, error=None):
        from http.server import BaseHTTPRequestHandler

        self.requests = requests = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, self.headers.get("Authorization"), body))
                kind = (body.get("response_format") or {}).get("type", "none")
                if status != 200:
                    code, out = status, {"error": error}
                elif kind not in accepts:
                    code, out = 400, {"error": {"message": f"response_format {kind} not supported"}}
                else:
                    code, out = 200, {"choices": [{"message": {"content": answer},
                                                   "finish_reason": "stop"}],
                                      "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
                data = json.dumps(out).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"


SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}


def test_openai_backend_falls_back_to_what_the_server_accepts():
    from depend_shirudo_op.infrastructure.models.openai_compat import OpenAICompatModel

    fake = FakeOpenAI(accepts={"json_object"}, answer='Sure:\n```json\n{"ok": true}\n```')
    model = OpenAICompatModel(fake.url, "sk-secret", "m")
    assert model._call("sys", "user", SCHEMA) == {"ok": True}
    kinds = [(r[2].get("response_format") or {}).get("type", "none") for r in fake.requests]
    assert kinds == ["json_schema", "json_object"]
    assert fake.requests[0][:2] == ("/v1/chat/completions", "Bearer sk-secret")
    assert "JSON Schema" in fake.requests[1][2]["messages"][1]["content"]
    model._call("sys", "user", SCHEMA)
    assert len(fake.requests) == 3       # it remembered; no second failed attempt
    assert model.usage == {"input_tokens": 14, "output_tokens": 6, "calls": 2}
    fake.httpd.shutdown()


def test_openai_backend_reports_a_bad_key_and_a_spent_quota_and_stops():
    from depend_shirudo_op.domain.case import ForgeError
    from depend_shirudo_op.infrastructure.models.openai_compat import OpenAICompatModel

    for status, error, category in (
            (401, {"message": "Incorrect API key"}, "model_auth"),
            (429, {"message": "You exceeded your current quota", "code": "insufficient_quota"},
             "model_quota")):
        fake = FakeOpenAI(accepts=set(), status=status, error=error)
        model = OpenAICompatModel(fake.url, "k", "m")
        with pytest.raises(ForgeError) as e:
            model._call("s", "u", SCHEMA)
        assert e.value.category == category and len(fake.requests) == 1
        with pytest.raises(ForgeError):
            model._call("s", "u", SCHEMA)
        assert len(fake.requests) == 1   # nothing more is sent this pass
        fake.httpd.shutdown()

    fake = FakeOpenAI(accepts={"json_schema"}, answer='{"wrong": 1}')
    bad = OpenAICompatModel(fake.url, "k", "m")
    bad.retries = 0
    with pytest.raises(ForgeError, match="lacks ok"):
        bad._call("s", "u", SCHEMA)
    fake.httpd.shutdown()


def test_the_dashboard_can_test_the_saved_settings(op):
    fake = FakeOpenAI(accepts={"json_schema"})
    call(op, "POST", "/api/settings", {"backend": "openai", "endpoint": fake.url, "model": "m",
                                       "api_key": "sk-" + "k" * 20}, DASH)
    status, answer = call(op, "POST", "/api/settings/test", {}, DASH)
    assert status == 200 and answer["ok"] and "m answered" in answer["message"]
    fake.httpd.shutdown()
    fake.httpd.server_close()   # so that the next connection is refused, not left waiting
    answer = call(op, "POST", "/api/settings/test", {}, DASH)[1]
    assert not answer["ok"] and "model_unreachable" in answer["message"]


# -- Claude Code: sign-in, disable, enable -----------------------------------

def fake_claude(tmp_path, logged_in=True):
    """A stand-in for the claude CLI: `auth status` and `auth login`."""
    script = tmp_path / "claude"
    script.write_text(f"""#!/bin/sh
if [ "$1 $2" = "auth status" ]; then
  echo '{{"loggedIn": {str(logged_in).lower()}, "authMethod": "claude.ai", "email": "someone@example.com", "orgName": "Secret Org", "loginExpiresAt": "2027-01-01T00:00:00Z"}}'
elif [ "$1 $2" = "auth login" ]; then
  echo "Opening browser to sign in: https://claude.example/oauth?code=abc"
  touch "{tmp_path}/login-ran"
fi
""")
    script.chmod(0o755)
    return str(script)


def test_claude_code_status_shows_no_account_details(op, monkeypatch):
    monkeypatch.setenv("DEPEND_SHIRUDO_CLAUDE_BIN", fake_claude(op.tmp))
    status = call(op, "GET", "/api/state")[1]["settings"]["claude_code"]
    assert status["available"] and status["logged_in"] and status["enabled"]
    assert status["method"] == "claude.ai" and status["expires"].startswith("2027")
    text = json.dumps(call(op, "GET", "/api/state")[1])
    assert "someone@example.com" not in text and "Secret Org" not in text


def test_claude_code_sign_in_is_started_by_the_cli(op, monkeypatch):
    import time

    monkeypatch.setenv("DEPEND_SHIRUDO_CLAUDE_BIN", fake_claude(op.tmp))
    assert call(op, "POST", "/api/claude/login")[0] == 403
    status, answer = call(op, "POST", "/api/claude/login", {}, DASH)
    assert status == 200 and answer["ok"]
    deadline = time.time() + 5
    while not (op.tmp / "login-ran").exists() and time.time() < deadline:
        time.sleep(0.05)
    assert (op.tmp / "login-ran").exists()

    monkeypatch.setenv("DEPEND_SHIRUDO_CLAUDE_BIN", str(op.tmp / "missing"))
    op._login = None
    answer = call(op, "POST", "/api/claude/login", {}, DASH)[1]
    assert not answer["ok"] and "not found" in answer["message"]


def test_disabling_claude_code_stops_model_calls_now_and_later(op, monkeypatch):
    from depend_shirudo_op.infrastructure.models.claude_code import ClaudeCodeModel

    monkeypatch.setenv("DEPEND_SHIRUDO_CLAUDE_BIN", fake_claude(op.tmp))
    running = ClaudeCodeModel(cli="/bin/true")
    op.args.current_model = running                 # a pass is in the middle of its work
    answer = call(op, "POST", "/api/claude/disable", {}, DASH)[1]
    assert answer["ok"] and answer["claude_code"]["enabled"] is False
    assert "disabled" in running.exhausted          # the running pass makes no further call
    assert op.paused() == "Claude Code is disabled"
    # A pass that had not reached its first model call yet gets a model that makes none.
    assert models.make(op.args).exhausted == "Claude Code is disabled"
    assert call(op, "GET", "/api/state")[1]["scan"]["paused"] == "Claude Code is disabled"
    assert call(op, "POST", "/api/settings/test", {}, DASH)[1] == {
        "ok": False, "message": "Claude Code is disabled"}
    # Saving other settings does not switch it back on by accident.
    call(op, "POST", "/api/settings", {"model": "claude-opus-5-5"}, DASH)
    assert op.settings()["claude_code_enabled"] is False
    # Another backend is not affected by the switch.
    call(op, "POST", "/api/settings", {"backend": "openai", "endpoint": "http://127.0.0.1:1/v1",
                                       "model": "m"}, DASH)
    assert op.paused() is None
    call(op, "POST", "/api/settings", {"backend": "claude-code", "model": "claude-opus-5-5"}, DASH)
    assert call(op, "POST", "/api/claude/enable", {}, DASH)[1]["claude_code"]["enabled"] is True
    assert op.paused() is None


def test_engine_status_counts_refusals_and_goes_into_the_inventory(tmp_path):
    from depend_shirudo.application.engine import Engine
    from depend_shirudo.infrastructure import inventory
    from depend_shirudo.infrastructure.source import LocalDirSource
    from depend_shirudo_spec.trust import UnsignedVerifier
    import targets

    tree = str(tmp_path / "tree")
    add_upatch(tree, "neg", "targets:plain", GUARD, mode="observe")
    engine = Engine(LocalDirSource(tree), UnsignedVerifier(), emit=lambda *a, **k: None)
    try:
        engine.reconcile()
        targets.plain(-1), targets.plain(-2), targets.plain(3)
        writer = inventory.Writer(str(tmp_path / "inv"), status=engine.status)
        assert writer.write() is True and writer.write() is False
        targets.plain(-5)
        assert writer.write() is True   # the count changed
        report = reports.upatches([str(tmp_path / "inv")])["neg"]
        assert report["hits"] == 3 and [m for _, m in report["modes"]] == ["observe"]
    finally:
        for inst in list(engine.applied.values()):
            inst.revert()


def test_the_service_starts_as_the_command_starts_it(tmp_path):
    """The path `depend-shirudo-op` takes: key, lock, operator, socket."""
    data = str(tmp_path / "op")

    def options():
        return Options(data=data, no_scan=True, listen="127.0.0.1:0")

    operator, httpd = server.start(options())
    try:
        assert os.path.exists(os.path.join(data, "keys", "signing_key.pem"))
        assert len(os.listdir(os.path.join(data, "trusted"))) == 1      # the public key, for targets
        assert operator.args.key and operator.token
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        operator.url = f"http://127.0.0.1:{httpd.server_address[1]}"
        assert call(operator, "GET", "/api/state")[1]["operator"]["signing"] is True
        # A second operator on the same directory is refused.
        with pytest.raises(SystemExit, match="another operator"):
            server.start(options())
    finally:
        httpd.shutdown()
        httpd.server_close()


# -- reports through logs, a tree on a web server, keys from the environment --

def test_reports_arrive_through_a_log(op, monkeypatch):
    """A target that only writes to its log; a collector forwards the lines."""
    from depend_shirudo.infrastructure import identity, report
    from depend_shirudo_op.interface.service import ingest

    monkeypatch.setenv("DEPEND_SHIRUDO_SERVICE", "checkout")
    monkeypatch.setenv("DEPEND_SHIRUDO_SERVICE_VERSION", "v7")
    publish(op)
    lines = []

    def emit(event, **fields):
        lines.append("2026-11-27T00:00:00Z stdout F " + json.dumps(   # what a collector prefixes
            dict({"ts": 1.0 + len(lines), "event": event}, **identity.fields(), **fields)))

    engine = Engine(HttpSource(op.url + "/tree"), UnsignedVerifier(), emit=emit)
    reporter = report.LogReporter(status=engine.status, heartbeat=0, emit=emit)
    try:
        engine.reconcile()
        targets.plain(-3)
        reporter.write()
        reporter.write()                                  # a heartbeat
        noise = ["INFO: 10.0.0.1 GET /health 200", "{not json", '{"event": "other app line"}']
        sent = ingest.forward(iter(lines + noise), op.url, op.token)
        assert sent == len(lines)                         # other application logs stay local
        assert op.ingest.taken == len(lines)
        state = call(op, "GET", "/api/state")[1]
        (target,) = state["targets"]
        assert target["online"] and target["service"] == "checkout" and target["version"] == "v7"
        assert target["upatches"][0]["hits"] == 1
        kinds = [e["event"] for e in state["events"]]
        assert "upatch_would_block" in kinds and "upatch_loaded" in kinds
        # The same log sent again changes nothing.
        ingest.forward(iter(lines), op.url, op.token)
        assert len(call(op, "GET", "/api/state")[1]["events"]) == len(kinds)
    finally:
        for inst in list(engine.applied.values()):
            inst.revert()
    assert call(op, "POST", "/v1/logs", {})[0] == 401


def test_processes_that_stop_reporting_are_forgotten(op):
    auth = {"Authorization": "Bearer " + op.token}
    for pid in (1, 2):
        call(op, "POST", "/v1/reports", {"host": "pod", "pid": pid, "packages": [], "started": 1.0}, auth)
    old = os.path.join(op.inventory_dir, "pod-1.json")
    os.utime(old, (1, 1))
    op.prune(older_than=900)
    assert os.listdir(op.inventory_dir) == ["pod-2.json"] and list(op.targets) == ["pod-2"]
    op.touch("pod-2")
    assert op.targets["pod-2"]["last_seen"] > 0


def test_a_tree_copied_to_any_web_server_is_enough(op, tmp_path):
    """The operator is not involved: a directory of files behind a web server."""
    import functools
    import http.server
    import shutil

    publish(op, mode="enforce")
    served = tmp_path / "bucket" / "tree"
    hook_log = []
    hook = __import__("depend_shirudo_op.application.publish", fromlist=["x"]).command_hook(
        f"cp -R {{dir}}/. {served}", hook_log.append)
    served.mkdir(parents=True)
    hook(op.tree_dir)
    assert hook_log == ["published the tree with: cp"] and (served / "tree.json").exists()

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(tmp_path / "bucket"))
    handler.log_message = lambda *a: None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    engine = Engine(HttpSource(f"http://127.0.0.1:{httpd.server_address[1]}/tree"),
                    UnsignedVerifier(), emit=lambda *a, **k: None)
    try:
        assert engine.reconcile()["loaded"][0]["id"] == "neg"
        with pytest.raises(UpatchBlocked):
            targets.plain(-1)
    finally:
        for inst in list(engine.applied.values()):
            inst.revert()
        httpd.shutdown()
        httpd.server_close()
    bad = __import__("depend_shirudo_op.application.publish", fromlist=["x"]).command_hook("false {dir}", hook_log.append)
    bad(op.tree_dir)
    assert "exited 1" in hook_log[-1]
    shutil.rmtree(served)


def test_one_replica_shows_its_dependency_chain_and_each_advisory(op, engine):
    """What the dashboard shows when a replica is picked."""
    publish(op, upatch_id="lib-ghsa-aaaa", mode="observe")
    tree = json.load(open(os.path.join(op.tree_dir, "tree.json")))
    engine.reconcile()
    targets.plain(-1)
    engine.reporter.write()
    (instance,) = op.targets
    # What the scan would have recorded for two advisories of one package of this replica.
    doc_path = os.path.join(op.inventory_dir, instance + ".json")
    doc = json.load(open(doc_path))
    doc["packages"] = [{"name": "app", "version": "1.0", "loaded": True, "modules": ["app"],
                        "requires": ["lib", "not-installed"]},
                       {"name": "lib", "version": "2.0", "loaded": True, "modules": ["lib.core"],
                        "requires": []}]
    json.dump(doc, open(doc_path, "w"))
    json_files.save(os.path.join(op.work, "advisories.json"), {
        "GHSA-aaaa|lib==2.0": {"id": "GHSA-aaaa", "package": "lib", "version": "2.0", "summary": "a"},
        "GHSA-bbbb|lib==2.0": {"id": "GHSA-bbbb", "package": "lib", "version": "2.0", "summary": "b"}})
    json_files.save(os.path.join(op.work, "state.json"), {
        "GHSA-aaaa|lib==2.0": "staged_observe", "GHSA-bbbb|lib==2.0": "upgrade_only"})
    # The published upatch answers GHSA-aaaa.
    tree["operations"][0]["fixes"] = ["GHSA-aaaa"]
    json.dump(tree, open(os.path.join(op.tree_dir, "tree.json"), "w"))

    status, replica = call(op, "GET", "/api/replica/" + instance)
    assert status == 200 and replica["online"] and replica["has_requires"]
    app, lib = replica["packages"]
    assert app["requires"] == ["lib"]                        # only what is installed here
    first, second = lib["advisories"]
    assert (first["id"], first["outcome"]) == ("GHSA-aaaa", "staged_observe")
    assert first["upatch"] == {"id": "lib-ghsa-aaaa", "mode": "observe", "target": "targets:plain",
                               "loaded": True, "hits": 1, "why_not": None}
    assert (second["id"], second["outcome"], second["upatch"]) == ("GHSA-bbbb", "upgrade_only", None)
    # A upatch that only observes lets every call through: that is not protection.
    assert (first["standing"], second["standing"]) == ("observed", "exposed")
    assert call(op, "GET", "/api/replica/nope-1")[0] == 404
    assert call(op, "GET", "/api/replica/..%2Fsettings")[0] == 404


def test_only_an_enforcing_upatch_with_nothing_left_untested_counts_as_protection():
    from depend_shirudo_op.interface.service.views import standing

    whole = {"covered": ["GHSA-aaaa"], "gaps": []}
    gap = {"kind": "route", "name": "shop: POST /upload", "detail": "not tested"}
    enforcing = {"loaded": True, "mode": "enforce"}
    assert standing(enforcing, whole) == "protected"
    assert standing(enforcing, dict(whole, gaps=[gap])) == "partial"
    assert standing(enforcing, None) == "partial"       # nobody wrote down what was tested
    assert standing(dict(enforcing, mode="observe"), whole) == "observed"
    assert standing(dict(enforcing, loaded=False), whole) == standing(None, whole) == "exposed"


def test_the_dashboard_is_told_what_a_published_upatch_was_not_tested_against(op):
    publish(op, upatch_id="lib-ghsa-aaaa", mode="observe")
    out = os.path.join(op.work, "cases", "lib-ghsa-aaaa", "out")
    os.makedirs(out)
    tested = {"covered": ["GHSA-aaaa"], "gaps": [
        {"kind": "advisory", "name": "GHSA-bbbb", "detail": "no exploit"}]}
    json_files.save(os.path.join(out, "report.json"), {"accepted": True, "coverage": tested})
    json_files.save(os.path.join(op.work, "cases", "lib-ghsa-aaaa", "case.json"), {"target": "t"})
    json_files.save(os.path.join(op.work, "results.json"), {
        "GHSA-aaaa|lib==2.0": {"outcome": "staged_observe", "case_id": "lib-ghsa-aaaa"}})
    (upatch,) = call(op, "GET", "/api/state")[1]["tree"]["upatches"]
    assert upatch["partial"] and upatch["coverage"] == tested
    shown = call(op, "GET", "/api/case/lib-ghsa-aaaa")[1]
    assert shown["partial"] and shown["coverage"] == tested


def test_how_much_runs_at_once_is_a_setting_and_defaults_to_everything(op):
    from depend_shirudo_op.application import scan

    public = call(op, "GET", "/api/state")[1]["settings"]
    assert (public["jobs"], public["budget_calls"]) == (0, 0)          # no limit unless set
    assert scan.workers(0, 12) == 12 and scan.workers(3, 12) == 3 and scan.workers(0, 0) == 1
    assert scan.workers(0, 500) == scan.MOST_AT_ONCE
    assert call(op, "POST", "/api/settings", {"jobs": 4, "budget_calls": 120}, DASH)[0] == 200
    assert (op.args.jobs, op.args.budget_calls) == (4, 120)
    assert call(op, "GET", "/api/state")[1]["operator"]["budget"] == 120
    # Other saves leave them alone; nonsense is refused.
    call(op, "POST", "/api/settings", {"model": "claude-opus-5-5"}, DASH)
    assert op.settings()["jobs"] == 4
    for bad in ({"jobs": -1}, {"jobs": "many"}, {"budget_calls": 1.5}, {"jobs": True}):
        assert call(op, "POST", "/api/settings", bad, DASH)[0] == 400
    call(op, "POST", "/api/settings", {"jobs": 0, "budget_calls": 0}, DASH)
    assert (op.args.jobs, op.args.budget_calls) == (0, 0)


DASHBOARD = {"X-Depend-Shirudo": "dashboard"}


def test_a_upatch_written_by_hand_is_published_from_the_dashboard(op):
    body = {"id": "by-hand", "target": "targets:plain", "source": GUARD,
            "fixes": ["CVE-0000-0009"], "package": "somepkg", "specifier": "<2.0"}
    # Only the dashboard may: another site's page cannot send the header.
    assert call(op, "POST", "/api/upatches", body)[0] == 403
    status, answer = call(op, "POST", "/api/upatches", body, DASHBOARD)
    assert status == 200 and "observe mode" in answer["message"]      # observe unless told otherwise
    (published,) = call(op, "GET", "/api/state")[1]["tree"]["upatches"]
    assert (published["id"], published["mode"], published["fixes"]) == (
        "by-hand", "observe", ["CVE-0000-0009"])
    assert published["selector"] == {"dist": "somepkg", "specifier": "<2.0"}

    # What a person writes goes through the same gate as what a model writes.
    bad = dict(body, id="bad", source="def plain(x):\n    import os\n    return x\n")
    status, answer = call(op, "POST", "/api/upatches", bad, DASHBOARD)
    assert status == 400 and not answer["ok"]
    assert call(op, "POST", "/api/upatches", dict(body, target="no colon"), DASHBOARD)[0] == 400
    assert len(call(op, "GET", "/api/state")[1]["tree"]["upatches"]) == 1


def test_an_audit_runs_in_the_background_and_its_result_is_shown(op):
    import time

    assert call(op, "POST", "/api/audits/neighbours/run")[0] == 403
    status, answer = call(op, "POST", "/api/audits/neighbours/run", None, DASHBOARD)
    assert status == 200 and answer["ok"]
    for _ in range(100):
        audit = call(op, "GET", "/api/state")[1]["audits"]["neighbours"]
        if not audit["running"]:
            break
        time.sleep(0.05)
    assert audit["result"] == {"checked": 0, "at_fault": []}           # no case has been built
    assert call(op, "POST", "/api/audits/nonsense/run", None, DASHBOARD)[0] == 404


def test_admin_and_report_tokens_are_not_interchangeable(op):
    read = "/api/state"
    assert call(op, "GET", read, admin=False)[0] == 401
    assert call(op, "GET", read, headers={"Authorization": "Bearer " + op.token})[0] == 401
    assert call(op, "POST", "/api/target-settings", {}, DASH, admin=False)[0] == 401
    assert call(op, "GET", read, headers={"Host": "unrelated.example"})[0] == 401
    assert call(op, "GET", read, headers={"Origin": "https://unrelated.example"})[0] == 401
    assert call(op, "POST", "/v1/reports", {},
                {"Authorization": "Bearer " + op.admin_token})[0] == 401
    state = json.dumps(call(op, "GET", read)[1])
    assert op.token not in state and op.admin_token not in state
    for name in ("admin_token", "report_token"):
        assert os.stat(os.path.join(op.data, name)).st_mode & 0o777 == 0o600


def test_authorized_operator_cannot_generate_an_unsigned_env_file(op):
    assert call(op, "POST", "/api/target-settings", {}, DASH)[0] == 503


def test_switching_endpoint_discards_key_and_never_reuses_environment(op, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "environment-one")
    monkeypatch.setenv("DEPEND_SHIRUDO_API_KEY", "environment-two")
    op.save_settings({"backend": "openai", "endpoint": "https://one.example/v1", "api_key": "example"})
    assert models.make(op.args).api_key == "example"
    op.save_settings({"endpoint": "https://one.example/v1/"})
    assert models.make(op.args).api_key == "example"
    for endpoint in ["https://one.example/v2", "https://two.example/v1", "http://127.0.0.1:8030/v1"]:
        op.save_settings({"endpoint": endpoint})
        assert not op.public_settings()["key_set"]
        assert not models.make(op.args).api_key
    op.save_settings({"endpoint": "https://api.openai.com/v1"})
    assert models.make(op.args).api_key == "environment-two"


def test_a_new_operator_enforces_after_fifteen_minutes_and_keeps_a_saved_choice(tmp_path):
    args = Options(data=str(tmp_path))
    assert args.promote_after == 900 and args.promote_calls == 300
    operator = server.Operator(tmp_path, args)
    assert args.promote_after == 900 and operator.public_settings()["promote_after"] == 900
    operator.save_settings({"jobs": 1})                    # saving something else keeps the period
    assert server.Operator(tmp_path, Options()).args.promote_after == 900
    operator.save_settings({"promote_after": -1})          # "a person promotes" outlives a restart
    assert args.promote_after is None
    assert server.Operator(tmp_path, Options()).args.promote_after is None


def test_old_settings_need_explicit_key_and_promotion_confirmation(tmp_path):
    args = Options(data=str(tmp_path))
    assert args.promote_after == 900                        # the default, which an old file does not get
    (tmp_path / "settings.json").write_text(json.dumps({
        "endpoint": "https://example.org/v1", "backend": "openai", "api_key": "previous",
        "promote_after": 900,
    }))
    operator = server.Operator(tmp_path, args)
    assert args.promote_after is None and not args.api_key
    operator.save_settings({"jobs": 1})
    assert args.promote_after is None and not args.api_key
    operator.save_settings({"promote_after": 600, "api_key": "new"})
    restored = server.Operator(tmp_path, Options())
    assert restored.args.promote_after == 600 and restored.args.api_key == "new"
    restored.save_settings({"promote_after": -1})
    assert restored.args.promote_after is None


def test_ingest_removes_other_logs_and_unrelated_fields():
    from depend_shirudo_op.interface.service.ingest import forward

    lines = ['{"event":"other","instance":"svc","data":"private"}',
             'private prefix {"event":"heartbeat","instance":"svc","argv":"private"}']
    sent = []
    assert forward(lines, "https://reports.example", "test", post=sent.extend) == 1
    assert json.loads(sent[0]) == {"event": "heartbeat", "instance": "svc"}


def test_legacy_argv_is_not_exposed(op):
    op.take_report({"host": "demo", "pid": 2, "packages": [], "argv": "private"})
    assert "argv" not in op.targets["demo-2"]
    assert "private" not in json.dumps(op.targets)


@pytest.mark.parametrize("address", ["0.0.0.0:8780", ":8780", "operator.example:8780"])
def test_management_listener_is_local(tmp_path, address):
    with pytest.raises(SystemExit, match="127.0.0.1"):
        server.start(Options(data=str(tmp_path), listen=address))


def test_startup_requires_the_original_signer_and_valid_tree(tmp_path):
    from depend_shirudo_op.infrastructure import signing
    from depend_shirudo_spec.errors import TrustError
    from depend_shirudo_spec.trust import MLDSAVerifier

    private, pub, _ = signing.genkey(str(tmp_path / "keys"))
    args = Options(data=str(tmp_path), listen="127.0.0.1:0", no_scan=True)
    trusted = tmp_path / "trusted"
    with pytest.raises(TrustError, match="trusted public keys"):
        server.start(args)
    assert not (tmp_path / "target.env").exists()
    trusted.mkdir()
    for invalid in (None, b"short", bytes(2592)):
        if invalid is not None:
            (trusted / "trusted.pub").write_bytes(invalid)
        with pytest.raises(TrustError):
            server.start(args)
        assert not (tmp_path / "target.env").exists()
    (trusted / "trusted.pub").write_bytes(signing.public_key(private))
    op = server.Operator(tmp_path, args)
    env = dict(line.split("=", 1) for line in op.target_settings("127.0.0.1:8780").splitlines())
    assert "DEPEND_SHIRUDO_ALLOW_UNSIGNED" not in env and op.admin_token not in env.values()
    assert signing.public_key(private) in MLDSAVerifier.from_text(env["DEPEND_SHIRUDO_KEYS"]).keys.values()
    (tmp_path / "tree" / "tree.json").write_bytes(b"{}")
    with pytest.raises(TrustError):
        server.start(args)
    assert not (tmp_path / "tree" / "tree.json.sig").exists()


def test_old_report_chunks_and_non_inventory_logs_are_rejected(op):
    from depend_shirudo_op.interface.service.ingest import forward

    sensitive = {"host": "test", "pid": 4, "packages": [], "argv": "private"}
    chunk = {"event": "report", "instance": "test-4", "report": 3, "started": 1.0,
             "part": 1, "parts": 1, "data": json.dumps(sensitive)}
    sent = []
    assert forward([json.dumps(chunk)], "https://reports.example", "test", post=sent.extend) == 0
    assert sent == []
    assert not op.ingest.feed(json.dumps(chunk))
    assert not op.ingest.feed(json.dumps(dict(chunk, format="inventory-v1", part=0)))
    op.ingest.feed(json.dumps(dict(chunk, format="inventory-v1")))
    assert not op.targets


def test_saved_credentials_and_tokens_are_private(op):
    from pathlib import Path
    from stat import S_IMODE

    data = Path(op.data)
    op.save_settings({"backend": "openai", "endpoint": "https://example.invalid/v1",
                      "api_key": "placeholder"})
    for name in ("settings.json", "report_token", "admin_token"):
        assert S_IMODE((data / name).stat().st_mode) == 0o600
    assert not list(data.glob(".settings-*"))


def test_snapshot_distinguishes_observations_from_real_refusals_and_stale_modes(op, engine):
    publish(op)
    engine.reconcile()
    targets.plain(-1)
    engine.reporter.write()
    before = op.state()
    assert before["deployment"] == {"enforcing": 0, "observing": 1, "blocked": 0}
    assert before["tree"]["upatches"][0]["hits"] == 1
    generation = before["tree"]["generation"]
    assert call(op, "POST", "/api/upatches/neg/promote", {"generation": generation}, DASH)[0] == 200
    stale = op.state()
    row = stale["tree"]["upatches"][0]
    assert row["review"] == ["unconfirmed"] and row["outdated_on"] == 1
    assert not row["loaded_on"] and not stale["deployment"]["enforcing"]
    status, data = call(op, "POST", "/api/upatches/neg/withdraw", {"generation": generation}, DASH)
    assert status == 409 and data["reason"] == "stale_tree"
    assert call(op, "POST", "/api/upatches/neg/withdraw", {"generation": True}, DASH)[0] == 400
    assert engine.reconcile()["loaded"][0]["hits"] == 0
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)
    engine.reporter.write()
    assert op.state()["deployment"] == {"enforcing": 1, "observing": 0, "blocked": 1}
    target = next(iter(op.targets.values()))
    target["upatches"][0].pop("hits_by_mode")
    assert op.state()["deployment"]["blocked"] is None
    target["last_seen"] = 0
    assert not op.state()["deployment"]["enforcing"]


def test_replica_in_state_uses_one_snapshot_and_checks_payload(op, engine, monkeypatch):
    publish(op)
    engine.reconcile()
    engine.reporter.write()
    instance = next(iter(op.targets))
    package = {"name": "lib", "version": "2.0", "loaded": True, "requires": []}
    inventory = os.path.join(op.inventory_dir, instance + ".json")
    doc = json_files.load(inventory)
    doc["packages"] = [package, dict(package, version="3.0")]
    json_files.save(inventory, doc)
    path = os.path.join(op.tree_dir, "tree.json")
    tree = json_files.load(path)
    tree["operations"][0].update(fixes=["GHSA-one"], selector={"dist": "lib", "specifier": "==2.0"})
    json_files.save(path, tree)
    json_files.save(os.path.join(op.work, "advisories.json"), {
        f"GHSA-one|lib=={v}": {"id": "GHSA-one", "package": "lib", "version": v} for v in ["2.0", "3.0"]})
    reads = []
    original = op._advisories
    def counted(results):
        reads.append(1)
        return original(results)
    monkeypatch.setattr(op, "_advisories", counted)
    status, state = call(op, "GET", "/api/state?replica=")
    assert status == 200 and len(reads) == 1 and state["replica"]["instance"] == instance
    assert [p["observing"] for p in state["packages"]] == [1, 0]
    first, second = state["replica"]["packages"]
    assert first["advisories"][0]["standing"] == "observed"
    assert second["advisories"][0]["upatch"] is None
    doc["upatches"]["loaded"][0]["payload_sha256"] = "0" * 64
    json_files.save(inventory, doc)
    item = op.state(replica=instance)["replica"]["packages"][0]["advisories"][0]
    assert item["standing"] == "exposed" and item["upatch"]["why_not"] == "outdated"
    op.targets[instance]["last_seen"] = 0
    item = op.replica(instance)["packages"][0]["advisories"][0]
    assert item["standing"] == "exposed" and item["upatch"]["why_not"] == "offline"


def test_scan_requests_do_not_queue_duplicates_or_claim_disabled_work(op):
    def request():
        return call(op, "POST", "/api/scan/run", {}, DASH)
    assert not op.state()["scan"]["enabled"]
    assert request() == (409, {"ok": False, "reason": "scan_disabled"})
    assert not op.wake.is_set()
    op.args.no_scan = False
    assert request()[0] == 202 and op.state()["scan"]["pending"]
    assert request() == (409, {"ok": False, "reason": "scan_busy"})
    op.wake.clear()
    op.scan["running"] = True
    assert request()[0] == 409 and not op.wake.is_set()


def test_operator_upgrade_reuses_existing_private_directory(tmp_path, monkeypatch):
    from depend_shirudo_op.interface.cli import options_from_environment
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DEPEND_SHIRUDO_OP_DATA", raising=False)
    assert options_from_environment().data == ".depend-shirudo"
    (tmp_path / ".pyshirudo").mkdir()
    (tmp_path / ".pyshirudo/admin_token").touch()
    assert options_from_environment().data == ".pyshirudo"
    (tmp_path / ".depend-shirudo").mkdir()
    assert options_from_environment().data == ".depend-shirudo"
    monkeypatch.setenv("DEPEND_SHIRUDO_OP_DATA", "custom")
    assert options_from_environment().data == "custom"


def test_how_many_calls_are_needed_is_a_setting_of_at_least_one(op):
    dashboard = {"X-Depend-Shirudo": "dashboard"}
    assert call(op, "POST", "/api/settings", {"promote_calls": 3000}, dashboard)[0] == 200
    assert op.args.promote_calls == 3000
    assert op.args.promote_by == "both"
    assert call(op, "POST", "/api/settings", {"promote_by": "time"}, dashboard)[0] == 200
    assert op.args.promote_by == "time" and op.args.promote_calls == 3000
    assert call(op, "POST", "/api/settings", {"promote_by": "never"}, dashboard)[0] == 400
    for wrong in (0, -1, "300", True):
        assert call(op, "POST", "/api/settings", {"promote_calls": wrong}, dashboard)[0] == 400


def test_a_call_count_alone_does_not_make_a_report_each_time(op, engine):
    from depend_shirudo.infrastructure.report import Reporter as Quiet

    publish(op)
    engine.reconcile()
    quiet = Quiet(op.url, token=op.token, status=engine.status, heartbeat=3600)
    sent = []
    quiet._post = sent.append
    for _ in range(300):
        targets.plain(1)
        quiet.write()
    assert len(sent) == 9                       # the 1st, 2nd, 4th ... 256th


def test_the_webhook_url_goes_in_and_only_its_host_comes_out(op):
    dashboard = {"X-Depend-Shirudo": "dashboard"}
    assert call(op, "POST", "/api/notices/test", headers=dashboard)[1] == {
        "ok": False, "message": "no webhook is set"}
    url = "http://127.0.0.1:9/hush-hush?key=hush"
    assert call(op, "POST", "/api/settings", {"notify_url": url}, dashboard)[0] == 200
    assert op.args.notify_url == url and op.settings()["notify_url"] == url
    state = json.dumps(call(op, "GET", "/api/state")[1])
    assert '"notify_host": "127.0.0.1"' in state and "hush" not in state
    worked = call(op, "POST", "/api/notices/test", headers=dashboard)[1]
    assert not worked["ok"] and "hush" not in worked["message"]
    call(op, "POST", "/api/settings", {"model": "m"}, dashboard)              # saving the rest keeps it
    assert op.args.notify_url == url
    assert call(op, "POST", "/api/settings", {"notify_url": "http://example.invalid"}, dashboard)[0] == 400
    call(op, "POST", "/api/settings", {"clear_notify": True}, dashboard)
    assert op.args.notify_url is None


def test_the_signing_key_is_replaced_from_the_dashboard(tmp_path):
    from depend_shirudo_spec.trust import MLDSAVerifier

    args = Options(data=str(tmp_path / "op"), listen="127.0.0.1:0", no_scan=True, docker_port=-1)
    op, httpd = server.start(args)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    op.url = f"http://127.0.0.1:{httpd.server_port}"
    engine = None
    try:
        def settings():
            with open(os.path.join(op.data, "target.env")) as file:
                return dict(line.rstrip("\n").split("=", 1) for line in file)

        first = settings()
        assert first["DEPEND_SHIRUDO_KEYS_EPOCH"] == "1"
        add_upatch(op.tree_dir, "neg", "targets:plain", GUARD, key=args.key)
        engine = Engine(HttpSource(op.url + "/tree"), MLDSAVerifier.from_text(first["DEPEND_SHIRUDO_KEYS"]),
                        emit=lambda *a, **k: None)
        engine.reconcile()
        signer = op.signer_id
        assert call(op, "POST", "/api/keys/replace")[0] == 403              # not from the dashboard
        status, answer = call(op, "POST", "/api/keys/replace", headers={"X-Depend-Shirudo": "dashboard"})
        assert status == 200 and op.signer_id != signer and op.signer_id in answer["message"]
        engine.reconcile()
        with pytest.raises(UpatchBlocked):
            targets.plain(-1)
        assert engine.verifier.epoch == 2
        second = settings()
        assert second["DEPEND_SHIRUDO_KEYS_EPOCH"] == "2" and second["DEPEND_SHIRUDO_KEYS"] == first["DEPEND_SHIRUDO_KEYS"]
        os.rename(op.keyring.root, tmp_path / "offline.pem")
        assert call(op, "POST", "/api/keys/replace", headers={"X-Depend-Shirudo": "dashboard"})[0] == 409
        keys = call(op, "GET", "/api/state")[1]["operator"]["keys"]
        assert keys == {"epoch": 2, "root_here": False, "separate": True, "can_replace": False}
    finally:
        for installed in list(engine.applied.values()) if engine else ():
            installed.revert()
        httpd.shutdown()
        httpd.server_close()
        op.lock_file.close()


def test_combined_gate_and_confirmed_counts_survive_the_handoff(op, engine):
    """Real function calls and HTTP reports, with the elapsed time supplied by the test."""
    from depend_shirudo_op.application import anomalies

    op.save_settings({"promote_after": 900, "promote_by": "both", "promote_calls": 300})
    publish(op)
    engine.reconcile()
    for number in range(299):
        assert targets.plain(number) == 2 * number
    engine.reporter.write()
    promote.promote_soaked(op.args, op.log)
    row = op.state()["tree"]["upatches"][0]
    assert row["calls"] == 299 and row["mode"] == "observe"
    path = os.path.join(op.work, promote.OBSERVED)
    observed = json_files.load(path)
    observed["neg"]["since"] -= 901
    json_files.save(path, observed)
    promote.promote_soaked(op.args, op.log)
    assert op.state()["deployment"]["observing"] == 1
    assert targets.plain(5) == 10
    engine.reporter.write()
    promote.promote_soaked(op.args, op.log)
    pending = op.state()
    assert pending["tree"]["upatches"][0]["mode"] == "enforce"
    assert pending["tree"]["upatches"][0]["review"] == ["unconfirmed"]
    assert pending["deployment"]["enforcing"] == 0
    engine.reconcile()
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)
    engine.reporter.write()
    anomalies.check(op.args, op.log)
    after = call(op, "GET", "/api/state?replica=")[1]
    assert after["deployment"] == {"enforcing": 1, "observing": 0, "blocked": 1}
    assert after["notices"][0]["kind"] == "refusing"
    assert after["notices"][0]["facts"]["calls"] == 1
    assert not after["notices"][0]["exhausted"]


def test_observation_fault_trip_is_visible_and_stays_held_without_a_replica(op, engine):
    guard = "def plain(x):\n    return x.missing_attribute\n"
    add_upatch(op.tree_dir, "bad", "targets:plain", guard, mode="observe")
    engine.reconcile()
    for i in range(3):
        assert targets.plain(i) == i * 2
    engine.reporter.write()
    promote.promote_soaked(op.args, op.log)
    state = call(op, "GET", "/api/state")[1]
    row = state["tree"]["upatches"][0]
    assert row["held"]["faults"] == 3 and row["held"]["hits"] == 0
    assert set(row["review"]) == {"held", "unconfirmed"}
    assert [n["kind"] for n in state["notices"]] == ["broken"]
    op.prune(older_than=-1)
    promote.promote_soaked(op.args, op.log)
    assert op.state()["tree"]["upatches"][0]["held"]["faults"] == 3


def test_closing_the_server_stops_its_workers_and_releases_the_data_directory(tmp_path):
    """A new operator must be the only writer, even between runs in one process."""
    def options():
        return Options(data=str(tmp_path), no_scan=True, listen="127.0.0.1:0", docker_port=-1)
    previous = set(threading.enumerate())
    operator, httpd = server.start(options())
    workers = [thread for thread in threading.enumerate()
               if thread not in previous and thread.name in ("promote", "notices")]
    assert len(workers) == 2
    httpd.server_close()
    assert not [thread.name for thread in workers if thread.is_alive()]
    assert operator.lock_file.closed
    _, restarted = server.start(options())
    restarted.server_close()


def test_server_close_does_not_schedule_one_last_pass(tmp_path, monkeypatch):
    from depend_shirudo_op.application import publish as publisher, scan

    first = threading.Event()
    passes = []

    def run(*args):
        passes.append(1)
        first.set()

    monkeypatch.setattr(scan, "run_pass", run)
    options = Options(data=str(tmp_path), listen="127.0.0.1:0", docker_port=-1, publish_cmd="true")
    hooks = list(publisher.AFTER_PUBLISH)
    operator, httpd = server.start(options)
    try:
        assert first.wait(3)
    finally:
        httpd.server_close()
    assert passes == [1]
    assert not operator.request_scan()[0]
    assert publisher.AFTER_PUBLISH == hooks
    assert operator.lock_file.closed


def test_dashboard_rejects_invalid_refusal_before_publication(op):
    """Validation belongs on the write path and must leave the current tree alone."""
    publish(op)
    before = op.state()["tree"]
    request = {"id": "review", "target": "sample:amount",
               "source": "def amount(n):\n    if n < 0:\n        raise Blocked('negative', instance=ValueError())\n    return original(n)"}
    status, answer = call(op, "POST", "/api/upatches", request, DASH)
    assert status == 400 and not answer["ok"] and "instance" in answer["message"]
    assert op.state()["tree"] == before
    request["source"] = request["source"].replace("instance=", "instead=")
    assert call(op, "POST", "/api/upatches", request, DASH)[0] == 200
    after = op.state()["tree"]
    assert after["generation"] == before["generation"] + 1
    assert {p["id"]: p["mode"] for p in after["upatches"]} == {"neg": "observe", "review": "observe"}
