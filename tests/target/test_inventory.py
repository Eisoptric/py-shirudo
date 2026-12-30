"""What a process reports about itself, and how the operator reads it back."""

import json
import os
import sys

from depend_shirudo_op.infrastructure import reports


def test_inventory_lists_packages_and_what_is_imported(tmp_path):
    from depend_shirudo.infrastructure import inventory

    snap = inventory.snapshot()
    by_name = {p["name"]: p for p in snap["packages"]}
    assert by_name["pytest"]["loaded"] is True and by_name["depend-shirudo"]["version"]
    assert "pluggy" in by_name["pytest"]["requires"]           # the dependency chain's edges
    writer = inventory.Writer(str(tmp_path / "inv"))
    assert writer.write() is True and writer.write() is False
    merged = reports.merge([str(tmp_path / "inv")])
    mine = next(p for p in merged if p["name"] == "pytest")
    assert mine["loaded"] is True and "_pytest.main" in mine["modules"]


def test_inventory_reports_imported_modules_and_merges_them(tmp_path):
    from depend_shirudo.infrastructure import inventory

    by_name = {p["name"]: p for p in inventory.snapshot()["packages"]}
    assert "depend_shirudo.infrastructure.inventory" in by_name["depend-shirudo"]["modules"]
    a, b, old = tmp_path / "a.json", tmp_path / "b.json", tmp_path / "old.json"
    a.write_text(json.dumps({"packages": [{"name": "x", "version": "1", "loaded": True,
                                           "modules": ["x", "x.a"]}]}))
    b.write_text(json.dumps({"packages": [{"name": "x", "version": "1", "loaded": True,
                                           "modules": ["x", "x.b"]}]}))
    assert reports.merge([str(a), str(b)])[0]["modules"] == ["x", "x.a", "x.b"]
    old.write_text(json.dumps({"packages": [{"name": "x", "version": "1", "loaded": True}]}))
    assert reports.merge([str(a), str(old)])[0]["modules"] is None


def test_identity_prefers_what_the_operator_named(monkeypatch):
    from depend_shirudo.infrastructure import identity

    for name in ("DEPEND_SHIRUDO_SERVICE", "K_SERVICE", "AWS_LAMBDA_FUNCTION_NAME", "FUNCTION_TARGET",
                 "DEPEND_SHIRUDO_SERVICE_VERSION", "K_REVISION", "AWS_LAMBDA_FUNCTION_VERSION"):
        monkeypatch.delenv(name, raising=False)
    assert identity.service() == identity.host() and identity.version() == ""
    monkeypatch.setenv("K_SERVICE", "checkout")
    monkeypatch.setenv("K_REVISION", "checkout-00042-abc")
    assert (identity.service(), identity.version()) == ("checkout", "checkout-00042-abc")
    monkeypatch.setenv("DEPEND_SHIRUDO_SERVICE", "pay ments/api")
    assert identity.service() == "pay-ments-api"
    assert identity.fields()["instance"].endswith(str(__import__("os").getpid()))


def test_log_reporter_writes_a_report_in_parts_and_then_only_heartbeats(monkeypatch):
    from depend_shirudo.infrastructure import report

    monkeypatch.setattr(report, "CHUNK", 500)   # small enough that this report needs several lines
    lines = []
    reporter = report.LogReporter(heartbeat=0, emit=lambda event, **f: lines.append((event, f)))
    assert reporter.write() is True
    parts = [f for e, f in lines if e == "report"]
    assert len(parts) > 1 and all(len(f["data"]) <= report.CHUNK for f in parts)
    assert [f["part"] for f in parts] == list(range(1, parts[0]["parts"] + 1))
    doc = json.loads("".join(f["data"] for f in parts))
    assert doc["service"] and doc["instance"] and any(p["name"] == "pytest" for p in doc["packages"])
    lines.clear()
    assert reporter.write() is False and [e for e, _ in lines] == ["heartbeat"]


def test_bundle_starts_the_engine_through_pythonpath_alone(tmp_path):
    """A plain interpreter, the bundle on PYTHONPATH, and a tree to read."""
    import os
    import subprocess
    import sys

    from depend_shirudo.interface import cli

    assert cli.main(["bundle", "--out", str(tmp_path / "bundle")]) == 0
    other = tmp_path / "apps"
    other.mkdir()
    (other / "sitecustomize.py").write_text("print('the application sitecustomize ran')\n")
    (tmp_path / "tree").mkdir()
    script = ("import sys, depend_shirudo.boot as b; started = b.wait(10); "
              "[r.write() for r in b.engine.reporters]; "
              "print('engine', started, b.engine is not None)")
    env = {"PATH": os.environ["PATH"], "DEPEND_SHIRUDO_TREE_DIR": str(tmp_path / "tree"),
           "DEPEND_SHIRUDO_ALLOW_UNSIGNED": "1", "DEPEND_SHIRUDO_REPORT": "log", "DEPEND_SHIRUDO_SERVICE": "svc",
           "PYTHONPATH": os.pathsep.join([str(tmp_path / "bundle"), str(other)])}
    r = subprocess.run([sys.executable, "-S", "-c", "import site; site.main(); " + script],
                       capture_output=True, text=True, env=env, timeout=60)
    assert "engine True True" in r.stdout, r.stderr
    assert "the application sitecustomize ran" in r.stdout      # it still got its turn
    events = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
    started = next(e for e in events if e["event"] == "engine_started")
    assert started["verifier"] == "reject-all"  # legacy unsigned flag is ignored
    assert (tmp_path / "bundle" / "LICENSE").read_text().startswith("BSD 2-Clause")
    assert started["service"] == "svc" and started["report"] == "log"
    assert any(e["event"] == "report" for e in events)

    # Without the variables the same interpreter does not even load the engine.
    quiet = {"PATH": env["PATH"], "PYTHONPATH": env["PYTHONPATH"]}
    r = subprocess.run([sys.executable, "-S", "-c",
                        "import site, sys; site.main(); print('depend_shirudo.application.engine' in sys.modules)"],
                       capture_output=True, text=True, env=quiet, timeout=60)
    assert r.stdout.strip().endswith("False") and r.stderr == ""


def test_engine_starts_only_in_the_processes_it_is_meant_for(monkeypatch):
    """A container runs pip and scripts as well as its service."""
    import sys

    from depend_shirudo import boot

    for name in boot._SOURCES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("DEPEND_SHIRUDO_ONLY", raising=False)
    assert boot.configured() is False
    monkeypatch.setenv("DEPEND_SHIRUDO_TREE_URL", "http://127.0.0.1:1/tree")
    assert boot.configured() is True
    monkeypatch.setenv("DEPEND_SHIRUDO_ONLY", "uvicorn, gunicorn")
    monkeypatch.setattr(sys, "orig_argv", ["python", "-m", "pip", "show", "x"], raising=False)
    assert boot.configured() is False
    monkeypatch.setattr(sys, "orig_argv", ["python", "-m", "uvicorn", "shop.main:app"], raising=False)
    assert boot.configured() is True


def test_source_is_sent_only_when_asked_and_in_full_only_when_it_changed(tmp_path, monkeypatch):
    from depend_shirudo.infrastructure import appsource, report

    app = tmp_path / "app"
    (app / "pkg").mkdir(parents=True)
    (app / "main.py").write_text("print('hello')\n")
    (app / "pkg" / "views.py").write_text("X = 1\n")
    (app / "notes.txt").write_text("not python")
    monkeypatch.setenv("DEPEND_SHIRUDO_SOURCE_DIR", str(app))

    monkeypatch.delenv("DEPEND_SHIRUDO_SEND_SOURCE", raising=False)
    assert "source" not in report.document(None, 0.0) or report.document(None, 0.0)["source"] is None
    assert report.document(None, 0.0, appsource.Sender())["source"] is None   # off by default

    monkeypatch.setenv("DEPEND_SHIRUDO_SEND_SOURCE", "1")
    sender = appsource.Sender()
    first = report.document(None, 0.0, sender)["source"]
    assert sorted(first["files"]) == ["main.py", os.path.join("pkg", "views.py")]
    assert not first["truncated"]
    # Not known to have arrived (the operator was down): the full copy goes again.
    assert "files" in report.document(None, 0.0, sender)["source"]
    sender.delivered()
    # Unchanged: only the digest goes out again.
    assert report.document(None, 0.0, sender)["source"] == {"sha256": first["sha256"]}
    (app / "main.py").write_text("print('changed')\n")
    changed = report.document(None, 0.0, sender)["source"]
    sender.delivered()
    assert changed["sha256"] != first["sha256"] and "files" in changed


def test_source_without_a_directory_is_the_imported_application_modules(tmp_path, monkeypatch):
    import importlib

    from depend_shirudo.infrastructure import appsource

    (tmp_path / "myshopapp.py").write_text("NAME = 'shop'\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delenv("DEPEND_SHIRUDO_SOURCE_DIR", raising=False)
    importlib.import_module("myshopapp")
    # The test process has imported far more than an application would: no limit here.
    monkeypatch.setattr(appsource, "MAX_TOTAL", 10 ** 9)
    try:
        files = appsource.collect()["files"]
    finally:
        sys.modules.pop("myshopapp", None)
    assert any(name.endswith("myshopapp.py") for name in files)
    # Installed packages, the standard library and depend-shirudo itself are not the application.
    assert not any("site-packages" in name or name.endswith(("json/__init__.py", "appsource.py"))
                   for name in files)
