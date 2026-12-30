import json
import os
import re
import shutil

import pytest

from depend_shirudo_spec import tree as tree_mod
from depend_shirudo_op.application import builder, promote, publish, scan, triage, watch
from depend_shirudo_op.domain import advisory as advisories
from depend_shirudo_op.domain import coverage
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.domain.excerpt import excerpt
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import installed, json_files, models, osv, sandbox, upstream
from depend_shirudo_op.application.progress import Progress
from publishing import add_upatch
from depend_shirudo_op.application.options import Options


def scan_options(**given):
    """What a pass is told, as a stand-alone scan would have been: nothing
    is promoted unless a test says after how long."""
    given.setdefault("promote_after", None)
    return Options(**given)

DEMO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")
ORACLE = open(os.path.join(DEMO, "forge_case", "oracle.py")).read()
GOOD = open(os.path.join(DEMO, "patches", "files-traversal.py")).read()

FINDING = {"package": "vulnlib", "version": "1.4.1", "loaded": True, "advisory": {
    "id": "GHSA-test-0001", "aliases": ["CVE-0000-0001"], "summary": "path traversal",
    "details": "read_user_file joins the name onto the base directory.",
    "fixed_in": ["1.3.9", "1.4.2", "2.0.0"],
    "references": ["https://github.com/example/vulnlib/commit/abc1234",
                   "https://evil.example/commit/abc1234", "https://github.com/example/vulnlib"]}}

PATCH = """From abc
diff --git a/vulnlib/files.py b/vulnlib/files.py
--- a/vulnlib/files.py
+++ b/vulnlib/files.py
@@ -1 +1 @@
+    if ".." in name: raise ValueError
diff --git a/tests/test_files.py b/tests/test_files.py
+def test_x(): pass
"""


def install(package, version, dest):
    """Stands in for pip: the demo library, and a copy with the bug fixed."""
    shutil.copytree(os.path.join(DEMO, "vulnlib"), os.path.join(dest, "vulnlib"))
    if version != "1.4.1":
        path = os.path.join(dest, "vulnlib", "files.py")
        source = open(path).read()
        fixed = source.replace(
            "    with open(",
            "    if '..' in name.split('/') or name.startswith('/'):\n"
            "        raise ValueError('bad name')\n"
            "    with open(")
        assert fixed != source
        open(path, "w").write(fixed)


class Model:
    """Plays back triage and oracle answers by the schema asked for."""

    def __init__(self, verdict, oracles):
        self.verdict, self.oracles, self.asked = verdict, list(oracles), []

    def _call(self, system, user, schema):
        self.asked.append(user)
        if "verdict" in schema["properties"]:
            return self.verdict
        return {"notes": "", "oracle": self.oracles.pop(0)}


GUARD = {"verdict": "guard", "reason": "one function", "target": "vulnlib.files:read_user_file",
         "source_file": "vulnlib/files.py"}


def test_fixed_version_and_fix_diff():
    assert advisories.fixed_version(FINDING["advisory"], "1.4.1") == "1.4.2"
    assert advisories.fixed_version(FINDING["advisory"], "2.0.0") is None
    fetched = []
    diff = upstream.fix_diff(FINDING["advisory"], lambda url: fetched.append(url) or PATCH)
    # Only the github.com commit is fetched; test files are left out.
    assert fetched == ["https://github.com/example/vulnlib/commit/abc1234.patch"]
    assert "vulnlib/files.py" in diff and "test_files" not in diff


def test_excerpt_keeps_the_target_and_what_it_calls():
    source = ("def helper(x):\n    return x\n\n\ndef unrelated():\n    return 1\n\n\n"
              "class Handler:\n    def get(self, v):\n        return helper(v)\n") + "# pad\n" * 50
    assert excerpt(source, "Handler.get", limit=10_000) is None
    text = excerpt(source, "Handler.get", limit=200)
    assert "class Handler" in text and "def helper" in text and "unrelated" not in text


def test_build_validates_the_oracle_against_both_releases(tmp_path):
    # The first oracle's exploit is not one; its second benign input is refused by the fix.
    wrong = ORACLE.replace('EXPLOITS = ["../secret.env"]', 'EXPLOITS = ["hello.txt"]').replace(
        '"docs/./guide.txt"', '"docs/../hello.txt"')
    model = Model(GUARD, [wrong, ORACLE])
    lines = []
    record = builder.build(FINDING, str(tmp_path / "case"), model, sandbox.LocalRunner(),
                           example="# example", install=install, fetch=lambda url: PATCH,
                           log=lines.append)
    assert record["outcome"] == "case_ready" and record["oracle_attempts"] == 2
    assert record["fixed_version"] == "1.4.2"
    retry = model.asked[2]
    assert "is not exploited on the vulnerable release" in retry
    assert "behaves differently on the fixed release" in retry and "docs/../hello.txt" in retry
    case = Case(str(tmp_path / "case"))
    assert (case.package, case.version, case.target) == ("vulnlib", "1.4.1",
                                                        "vulnlib.files:read_user_file")
    assert builder.validate(case, sandbox.LocalRunner()) == []


REACH = [{"verdict": "reachable", "service": "shop", "entry": "GET /files/{name}",
          "route": "app.py download(name)\nvulnlib.files.read_user_file",
          "reason": "the attacker controls the name", "source_sha256": "ab" * 32}]
ROUTE = "shop: GET /files/{name}"
OTHER = dict(FINDING, advisory=dict(FINDING["advisory"], id="GHSA-other-0002",
                                    aliases=["CVE-0000-0002"], summary="another flaw"))


def _built(tmp_path, finding, oracles, reach=None):
    model = Model(GUARD, oracles)
    record = {"advisory": finding["advisory"]["id"], "package": "vulnlib", "version": "1.4.1",
              "case": None, "outcome": "to_build", "triage": GUARD, "fixed_version": "1.4.2",
              "reason": "one function"}
    if reach:
        record["reach"] = reach
    built = builder.build(finding, str(tmp_path / "case"), model, sandbox.LocalRunner(),
                          example="# example", install=install, assessed=(record, PATCH))
    return built, model, Case(str(tmp_path / "case"))


def test_the_route_source_triage_found_reaches_everyone_who_tests_the_upatch(tmp_path):
    from depend_shirudo_op.infrastructure.models import base

    oracle = ORACLE + f'\nCOVERS = {{"{ROUTE}": [0]}}\n'
    built, model, case = _built(tmp_path, FINDING, [oracle], REACH)
    assert built["outcome"] == "case_ready" and len(model.asked) == 1
    for text in (model.asked[0], base._red_brief(case), base._blue_brief(case)):
        assert "GET /files/{name}" in text and "app.py download(name)" in text
    assert f"Names COVERS has to account for:\n- {ROUTE}" in model.asked[0]
    assert built["coverage"] == {"covered": ["GHSA-test-0001"], "gaps": []}
    assert not coverage.is_partial(case.coverage)

    # Nothing to account for: the author is not asked to, and the brief says nothing of routes.
    plain, model, case = _built(tmp_path / "plain", FINDING, [ORACLE])
    assert "Names COVERS" not in model.asked[0] and "reaches the target" not in base._red_brief(case)
    assert plain["coverage"]["gaps"] == []


def test_a_route_nobody_tested_is_asked_for_once_and_then_written_down(tmp_path):
    built, model, case = _built(tmp_path, FINDING, [ORACLE, ORACLE], REACH)
    assert len(model.asked) == 2 and "COVERS gives no exploit for the route" in model.asked[1]
    assert built["outcome"] == "case_ready"         # a guard in part is better than none
    assert [(gap["kind"], gap["name"]) for gap in case.coverage["gaps"]] == [("route", ROUTE)]
    assert coverage.is_partial(case.coverage) and ROUTE in built["reason"]
    assert case.fixes == ["GHSA-test-0001", "CVE-0000-0001"]


def test_a_correction_that_breaks_the_oracle_does_not_replace_it(tmp_path):
    broken = ORACLE.replace('EXPLOITS = ["../secret.env"]', 'EXPLOITS = ["hello.txt"]')
    built, model, case = _built(tmp_path, FINDING, [ORACLE, broken], REACH)
    assert built["outcome"] == "case_ready" and len(model.asked) == 2
    assert case.lists()["exploits"] == ["../secret.env"]


def test_a_merged_advisory_without_an_exploit_is_not_claimed(tmp_path):
    merged = advisories.merge([FINDING, OTHER])
    oracle = ORACLE + '\nCOVERS = {"GHSA-test-0001": [0], "GHSA-other-0002": [7]}\n'
    built, model, case = _built(tmp_path, merged, [oracle, oracle])
    assert "COVERS gives no exploit for GHSA-other-0002" in model.asked[1]
    assert built["coverage"]["covered"] == ["GHSA-test-0001"]
    assert case.fixes == ["GHSA-test-0001", "CVE-0000-0001"]      # what the tree will say it fixes

    # An oracle that does not say what its exploits are for closes neither on record.
    built, _, case = _built(tmp_path / "silent", merged, [ORACLE, ORACLE])
    assert built["outcome"] == "case_ready" and case.fixes == []
    assert built["coverage"]["covered"] == [] and len(built["coverage"]["gaps"]) == 2


def test_each_merged_advisory_is_recorded_with_its_own_standing(tmp_path):
    """One upatch, two advisories, one of them tested: only that one is
    published. The other is on record as not covered, with its own route."""
    a_pass = scan.Pass(scan_options(work=str(tmp_path / "work")), lambda line: None)
    merged = advisories.merge([FINDING, OTHER])
    gap = {"kind": "advisory", "name": "GHSA-other-0002", "detail": "not tested"}
    routes = [dict(REACH[0], advisory="GHSA-test-0001"),
              dict(REACH[0], advisory="GHSA-other-0002", entry="POST /upload")]
    a_pass.settle(merged, {"advisory": "GHSA-test-0001", "outcome": "staged_observe",
                           "reason": "in tree", "case": "cases/vulnlib-ghsa-test-0001",
                           "reach": routes,
                           "coverage": {"covered": ["GHSA-test-0001"], "gaps": [gap]}})
    tested = a_pass.work.results["GHSA-test-0001|vulnlib==1.4.1"]
    untested = a_pass.work.results["GHSA-other-0002|vulnlib==1.4.1"]
    assert (tested["outcome"], tested["coverage"]["gaps"]) == ("staged_observe", [])
    assert (untested["outcome"], untested["coverage"]["gaps"]) == ("not_covered", [gap])
    assert "counts as not protected" in untested["reason"]
    assert [v["entry"] for v in untested["reach"]] == ["POST /upload"]
    state = a_pass.work.state
    assert state["GHSA-test-0001|vulnlib==1.4.1"] == "staged_observe"
    assert state["CVE-0000-0002|vulnlib==1.4.1"] == "not_covered"


def test_merging_keeps_the_route_of_every_advisory(tmp_path):
    a_pass = scan.Pass(scan_options(work=str(tmp_path / "work")), lambda line: None)
    record = {"triage": GUARD, "outcome": "to_build"}
    second = [dict(REACH[0], entry="POST /upload")]
    ((_, one),) = a_pass.merged_by_function([(FINDING, dict(record, reach=REACH)),
                                             (OTHER, dict(record, reach=second))])
    assert [(v["advisory"], v["entry"]) for v in one["reach"]] == [
        ("GHSA-test-0001", "GET /files/{name}"), ("GHSA-other-0002", "POST /upload")]
    told = coverage.in_words(coverage.routes_of(one["reach"]))
    assert "shop: POST /upload (for GHSA-other-0002)" in told
    # A sure no, or a verdict with no entry point, is not a route to test.
    assert coverage.routes_of([dict(REACH[0], verdict="unreachable"), dict(REACH[0], entry="")]) == []


def test_build_stops_at_triage_or_without_a_fix(tmp_path):
    never = lambda *a, **k: pytest.fail("nothing should be installed")  # noqa: E731
    verdict = dict(GUARD, verdict="upgrade_only", reason="the flaw is in C")
    record = builder.build(FINDING, str(tmp_path / "a"), Model(verdict, []), None,
                           example="", install=never, fetch=lambda url: PATCH)
    assert (record["outcome"], record["reason"]) == ("upgrade_only", "the flaw is in C")

    unfixed = dict(FINDING, advisory=dict(FINDING["advisory"], fixed_in=[]))
    record = builder.build(unfixed, str(tmp_path / "b"), Model(GUARD, []), None,
                           example="", install=never)
    assert record["outcome"] == "no_fix_released"


def test_build_gives_up_when_no_oracle_agrees_with_the_fix(tmp_path):
    wrong = ORACLE.replace('EXPLOITS = ["../secret.env"]', 'EXPLOITS = ["hello.txt"]')
    record = builder.build(FINDING, str(tmp_path / "case"), Model(GUARD, [wrong, "def (", wrong]),
                           sandbox.LocalRunner(), example="", install=install,
                           fetch=lambda url: PATCH, attempts=3)
    assert record["outcome"] == "build_failed" and "not exploited" in record["reason"]


def test_refuses_package_names_that_are_not_names():
    with pytest.raises(ForgeError, match="refusing to install"):
        upstream.docker_install("pkg; rm -rf /", "1.0", "/tmp/never")


def test_watch_reports_each_advisory_once(monkeypatch, tmp_path):
    asked = []
    monkeypatch.setattr(osv, "query_batch", lambda pkgs: asked.append(pkgs) or [
        ["GHSA-a"] if n == "vulnlib" else [] for n, _ in pkgs])
    monkeypatch.setattr(osv, "get", lambda vid, pkg: {"id": vid, "summary": "s"})
    packages = [{"name": "unused", "version": "1.0", "loaded": False},
                {"name": "vulnlib", "version": "1.4.1", "loaded": True},
                {"name": "other", "version": "2.0", "loaded": True}]
    state = {}
    found = watch.new_advisories(packages, state)
    assert asked[0] == [("other", "2.0"), ("vulnlib", "1.4.1")]  # only what is imported
    assert [(f["package"], f["advisory"]["id"]) for f in found] == [("vulnlib", "GHSA-a")]
    state[advisories.finding_key("GHSA-a", "vulnlib", "1.4.1")] = "upgrade_only"
    path = str(tmp_path / "w" / "state.json")
    json_files.save(path, state)
    assert watch.new_advisories(packages, json_files.load(path)) == []
    assert len(watch.new_advisories(packages, {}, include_unloaded=True)) == 1


def test_stage_adds_an_observe_mode_operation(tmp_path):
    case_dir = tmp_path / "case"
    builder.build(FINDING, str(case_dir), Model(GUARD, [ORACLE]), sandbox.LocalRunner(),
                  example="", install=install, fetch=lambda url: PATCH)
    publish.stage(str(tmp_path / "tree"), Case(str(case_dir)), GOOD, None)
    op = tree_mod.parse(open(tmp_path / "tree" / "tree.json", "rb").read()).desired()[
        "vulnlib-ghsa-test-0001"]
    assert op.mode == "observe" and op.selector == {"dist": "vulnlib", "specifier": "==1.4.1"}
    assert op.fixes == ["GHSA-test-0001", "CVE-0000-0001"] and op.source_sha256
    assert json.load(open(tmp_path / "tree" / "tree.json"))["operations"][0]["mode"] == "observe"


def test_watch_reports_a_vulnerability_once_whatever_it_is_called(monkeypatch):
    records = {"PYSEC-1": {"id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-a"]},
               "GHSA-a": {"id": "GHSA-a", "aliases": ["CVE-1"]},
               "GHSA-b": {"id": "GHSA-b", "aliases": []}}
    monkeypatch.setattr(osv, "query_batch", lambda pkgs: [["PYSEC-1", "GHSA-b", "GHSA-a"]])
    monkeypatch.setattr(osv, "get", lambda vid, pkg: records[vid])
    packages = [{"name": "lib", "version": "1.0", "loaded": True}]
    state = {}
    found = watch.new_advisories(packages, state)
    assert [f["advisory"]["id"] for f in found] == ["GHSA-a", "GHSA-b"]  # not PYSEC-1 as well
    advisories.mark_handled(state, found[0], "upgrade_only")
    assert state == {"GHSA-a|lib==1.0": "upgrade_only", "CVE-1|lib==1.0": "upgrade_only"}
    # Next pass: PYSEC-1 is the handled CVE-1 under another name.
    assert [f["advisory"]["id"] for f in watch.new_advisories(packages, state)] == ["GHSA-b"]


def test_an_unsure_triage_is_settled_by_building(tmp_path):
    unsure = dict(GUARD, verdict="unsure", reason="might be guardable")
    record = builder.build(FINDING, str(tmp_path / "case"), Model(unsure, [ORACLE]),
                           sandbox.LocalRunner(), example="", install=install,
                           fetch=lambda url: PATCH)
    assert record["outcome"] == "case_ready" and record["triage"]["verdict"] == "unsure"
    # Unsure with nothing to build on cannot go further.
    nothing = dict(unsure, target="", source_file="")
    record = builder.build(FINDING, str(tmp_path / "b"), Model(nothing, []), None, example="",
                           install=lambda *a: pytest.fail("no install"), fetch=lambda url: PATCH)
    assert record["outcome"] == "build_failed"
    assert "three verdicts" in triage.TRIAGE_SYSTEM and "say \"unsure\"" in triage.TRIAGE_SYSTEM


def test_scan_pass_triages_and_builds_in_parallel(tmp_path, monkeypatch, capsys):
    import threading

    def finding(n):
        return dict(FINDING, advisory=dict(FINDING["advisory"], id=f"GHSA-test-000{n}",
                                           aliases=[f"CVE-0000-000{n}"], references=[]))

    class Fake:
        """Thread-safe stand-in for the model: triage by advisory id, then
        the demo oracle and a patch that holds."""
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

        def __init__(self):
            self.threads, self.lock = set(), threading.Lock()

        def _call(self, system, user, schema):
            with self.lock:
                self.threads.add(threading.get_ident())
            import time
            time.sleep(0.05)  # long enough that the pool has to use a second thread
            if "verdict" in schema["properties"]:
                if "GHSA-test-0003" in user:
                    return dict(GUARD, verdict="upgrade_only", reason="data, not a call")
                return GUARD
            # Both advisories describe the one flaw, and the oracle says so.
            return {"notes": "", "oracle": ORACLE + (
                '\nCOVERS = {"GHSA-test-0001": [0], "GHSA-test-0002": [0]}\n')}

        def scout(self, case):
            return {"exploits": ["docs/../../secret.env"], "benign": ["./hello.txt"]}

        def blue(self, case, previous=None, feedback=None):
            # The fixed release raises ValueError for a bad name: so does the upatch.
            return GOOD.replace('Blocked("path traversal in file name")',
                                'Blocked("path traversal in file name", '
                                'instead=ValueError("bad name"))')

        def exam(self, case, corpus):
            return {"exploits": [], "benign": []}

        def red(self, case, patch, corpus, tried=None, blind=False):
            return {"bypasses": [], "false_positives": []}

    fake = Fake()
    monkeypatch.setattr(models, "make", lambda args: fake)
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(upstream, "docker_install", install)
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [finding(1), finding(2), finding(3)])
    (tmp_path / "inv.json").write_text('{"packages": []}')
    work, tree = tmp_path / "work", tmp_path / "tree"
    args = scan_options(inventory=[str(tmp_path / "inv.json")], work=str(work), tree=str(tree),
                        jobs=2, triage_jobs=3, clean_rounds=1, min_evidence=0)

    class Watched(Progress):
        """Keeps every stage each advisory went through, and what was being done."""
        def __init__(self):
            super().__init__()
            self.stages, self.said = {}, {}

        def at(self, finding, stage, target=None):
            super().at(finding, stage, target)
            self.stages.setdefault(finding["advisory"]["id"], []).append(stage)

        def doing(self, finding, line):
            super().doing(finding, line)
            self.said.setdefault(finding["advisory"]["id"], []).append(line.strip())

    watched = Watched()
    assert scan.run_pass(args, print, watched) == 0

    # A person watching saw each advisory move through the pipeline: the one
    # only an upgrade fixes left after triage, the two that share a function
    # went on as one row, and when the pass ended nothing was left in hand.
    assert watched.stages["GHSA-test-0003"] == ["waiting_for_triage", "triage"]
    assert watched.stages["GHSA-test-0002"] == ["waiting_for_triage", "triage", "waiting_to_build"]
    assert watched.stages["GHSA-test-0001"][-3:] == ["waiting_to_build", "building", "forging"]
    said = watched.said["GHSA-test-0001"]
    assert any("a model writes the oracle" in line for line in said)
    assert any("scout: red attacks" in line for line in said)
    assert any("blue writes a candidate" in line for line in said)
    assert any("it sits the exam" in line for line in said)
    assert watched.snapshot() == []

    out = capsys.readouterr().out
    # Two advisories name the same function: one case, one upatch that fixes both.
    assert "reachable: 2 advisory(ies) on 1 function(s)" in out
    assert "summary  1 staged_observe, 1 upgrade_only" in out
    ops = tree_mod.parse((tree / "tree.json").read_bytes()).desired()
    assert list(ops) == ["vulnlib-ghsa-test-0001"]
    report = json.loads((work / "cases" / "vulnlib-ghsa-test-0001" / "out" / "report.json").read_text())
    assert report["flow"] == "last" and report["accepted"]
    assert report["comparison"]["calls"]["same"] > 0
    assert report["rounds"][-1]["shape"]["form"] == report["comparison"]["form"]
    assert {"GHSA-test-0001", "GHSA-test-0002", "CVE-0000-0002"} <= set(
        ops["vulnlib-ghsa-test-0001"].fixes)
    state = json.load(open(work / "state.json"))
    assert state["GHSA-test-0003|vulnlib==1.4.1"] == "upgrade_only"
    assert state["GHSA-test-0001|vulnlib==1.4.1"] == "staged_observe"
    assert state["CVE-0000-0002|vulnlib==1.4.1"] == "staged_observe"
    assert len(fake.threads) > 1

    # The verdicts were kept: a second pass over the same findings asks nothing.
    calls = []
    monkeypatch.setattr(fake, "_call", lambda *a: calls.append(a) or pytest.fail("asked again"))
    os.remove(work / "state.json")
    args.triage_only = True
    assert scan.run_pass(args, print) == 0 and calls == []


@pytest.fixture(autouse=True)
def no_release_is_installed(monkeypatch):
    """No test installs a release to read its imports unless it says what
    the release holds."""
    monkeypatch.setattr(installed, "modules", lambda package, version, directory, install=None: {})


def test_a_target_in_a_module_that_loads_later_is_not_set_aside(tmp_path, monkeypatch, capsys):
    class Triage:
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

        def _call(self, system, user, schema):
            return GUARD

    release = {"vulnlib": ("", True),
               "vulnlib.other": ("def open(path):\n    from . import files\n", False),
               "vulnlib.files": ("", False)}
    waiting = dict(FINDING, modules=["vulnlib", "vulnlib.other"])   # not vulnlib.files
    monkeypatch.setattr(installed, "modules", lambda *a, **k: release)
    monkeypatch.setattr(models, "make", lambda args: Triage())
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [waiting])
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: "")
    (tmp_path / "inv.json").write_text('{"packages": []}')
    args = scan_options(inventory=[str(tmp_path / "inv.json")], work=str(tmp_path / "work"),
                        triage_only=True)
    assert scan.run_pass(args, print) == 0
    out = capsys.readouterr().out
    assert "vulnlib.files is not imported yet but can be (lazy: vulnlib.other > vulnlib.files)" in out
    assert "reachable: 1 advisory(ies) on 1 function(s)" in out
    assert "target_not_loaded" not in out


def test_a_target_in_a_module_nobody_imported_waits(tmp_path, monkeypatch, capsys):
    class Triage:
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

        def _call(self, system, user, schema):
            return GUARD

    waiting = dict(FINDING, modules=["vulnlib", "vulnlib.other"])   # not vulnlib.files
    monkeypatch.setattr(models, "make", lambda args: Triage())
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [waiting])
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: "")
    monkeypatch.setattr(upstream, "docker_install", lambda *a: pytest.fail("nothing to build"))
    (tmp_path / "inv.json").write_text('{"packages": []}')
    args = scan_options(inventory=[str(tmp_path / "inv.json")], work=str(tmp_path / "work"))
    assert scan.run_pass(args, print) == 0
    out = capsys.readouterr().out
    assert "target_not_loaded: vulnlib.files is not imported by any process" in out
    assert "reachable: 0 advisory(ies) on 0 function(s)" in out
    assert not os.path.exists(tmp_path / "work" / "state.json")  # it waits; nothing is settled


def test_a_failed_finding_is_tried_again_next_pass(tmp_path, monkeypatch, capsys):
    from depend_shirudo_op.domain.case import ForgeError

    class Refuses:
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

        def _call(self, system, user, schema):
            raise ForgeError("rate limited", "model_error")

    monkeypatch.setattr(models, "make", lambda args: Refuses())
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [FINDING])
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: "")
    (tmp_path / "inv.json").write_text('{"packages": []}')
    args = scan_options(inventory=[str(tmp_path / "inv.json")], work=str(tmp_path / "work"))
    assert scan.run_pass(args, print) == 0
    assert "summary  1 error" in capsys.readouterr().out
    assert not os.path.exists(tmp_path / "work" / "state.json")  # nothing remembered


def _observed_tree(tmp_path):
    tree = str(tmp_path / "tree")
    add_upatch(tree, "fix-1", "vulnlib.files:read_user_file", GOOD, mode="observe")
    return tree, tree_mod.parse(open(os.path.join(tree, "tree.json"), "rb").read()).desired()["fix-1"]


def _report(tmp_path, upatches):
    inv = tmp_path / "inv"
    inv.mkdir(exist_ok=True)
    (inv / "svc-1.json").write_text(json.dumps({"packages": [], "upatches": upatches}))
    return str(inv)


def _promote(tmp_path, tree, inv, observed_ago=None, after=600, staged_ago=99999, calls=300, by="both"):
    """One check. ``observed_ago``: when a process was first seen to run it,
    set by hand; without it that is what earlier checks wrote down."""
    import time
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    (work / "staged.json").write_text(json.dumps({"fix-1": time.time() - staged_ago}))
    if observed_ago is not None:
        payload = tree_mod.parse(open(os.path.join(tree, "tree.json"), "rb").read()).desired()["fix-1"].payload_sha256
        (work / "observed.json").write_text(json.dumps(
            {"fix-1": {"payload_sha256": payload, "since": time.time() - observed_ago, "calls": {"earlier": calls}}}))
    args = scan_options(inventory=[inv], work=str(work), tree=tree, promote_after=after, promote_by=by)
    lines = []
    promote.promote_soaked(args, lines.append)
    mode = tree_mod.parse(open(os.path.join(tree, "tree.json"), "rb").read()).desired()["fix-1"].mode
    return mode, lines


def test_a_upatch_enforces_after_its_observation_period(tmp_path):
    tree, op = _observed_tree(tmp_path)
    loaded = {"loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256, "mode": "observe",
                          "hits": 0}], "not_loaded": []}
    inv = _report(tmp_path, loaded)
    mode, lines = _promote(tmp_path, tree, inv, observed_ago=100)
    assert mode == "observe" and "waits: 1" in lines[0] and "none refused" in lines[0]
    mode, lines = _promote(tmp_path, tree, inv, observed_ago=700)
    assert mode == "enforce" and "now enforces" in lines[0]


def _runs(tmp_path, op, hits, started=1.0, mode="observe", payload=None, calls=0, faults=0):
    inv = _report(tmp_path, {"loaded": [{"id": "fix-1", "payload_sha256": payload or op.payload_sha256,
                                         "mode": mode, "hits": hits,
                                         "calls": calls, "faults": faults}], "not_loaded": []})
    path = os.path.join(inv, "svc-1.json")
    doc = json.loads(open(path).read())
    with open(path, "w") as file:
        json.dump(dict(doc, started=started), file)
    return inv


def _resume(tmp_path, tree, inv, op):
    args = scan_options(inventory=[inv], work=str(tmp_path / "work"), tree=tree, promote_after=600)
    return promote.resume(args, op)


def test_one_call_it_would_have_refused_holds_a_upatch(tmp_path):
    tree, op = _observed_tree(tmp_path)
    mode, lines = _promote(tmp_path, tree, _runs(tmp_path, op, 1), observed_ago=700)
    assert mode == "observe" and "is now held" in lines[0] and "refused 1 call(s)" in lines[0]
    # The process restarts and its count with it; the hold stays, and is not news.
    mode, lines = _promote(tmp_path, tree, _runs(tmp_path, op, 0, started=2.0), observed_ago=700)
    assert mode == "observe" and "stays held" in lines[0]
    # Also when nobody runs it for a while.
    assert _promote(tmp_path, tree, _report(tmp_path, {"loaded": [], "not_loaded": []}))[0] == "observe"
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 0, started=3.0), observed_ago=700)[0] == "observe"


def test_a_held_upatch_is_observed_again_from_the_start_and_held_again(tmp_path):
    tree, op = _observed_tree(tmp_path)
    inv = _runs(tmp_path, op, 3)
    _promote(tmp_path, tree, inv, observed_ago=700)
    assert _resume(tmp_path, tree, inv, op) and not _resume(tmp_path, tree, inv, op)
    # The same three calls do not hold it, and the period starts over.
    mode, lines = _promote(tmp_path, tree, inv)
    assert mode == "observe" and "waits: 0s" in lines[0]
    # A fourth does, and so does the first of a restarted process.
    assert "is now held" in _promote(tmp_path, tree, _runs(tmp_path, op, 4), observed_ago=700)[1][0]
    assert _resume(tmp_path, tree, inv := _runs(tmp_path, op, 4), op)
    assert "is now held" in _promote(tmp_path, tree, _runs(tmp_path, op, 1, started=2.0),
                                     observed_ago=700)[1][0]
    assert _resume(tmp_path, tree, inv := _runs(tmp_path, op, 1, started=2.0), op)
    assert _promote(tmp_path, tree, inv, observed_ago=700)[0] == "enforce"
    _promote(tmp_path, tree, inv)
    assert json.loads((tmp_path / "work" / "held.json").read_text()) == {}


def test_calls_of_another_payload_or_of_enforcing_do_not_hold_it(tmp_path):
    tree, op = _observed_tree(tmp_path)
    _promote(tmp_path, tree, _runs(tmp_path, op, 5, payload="0" * 64), observed_ago=700)
    _promote(tmp_path, tree, _runs(tmp_path, op, 5, mode="enforce"), observed_ago=700)
    assert not (tmp_path / "work" / "held.json").exists()
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 0), observed_ago=700)[0] == "enforce"


def test_a_new_hold_is_logged_once_by_the_running_service(tmp_path):
    tree, op = _observed_tree(tmp_path)
    args = scan_options(inventory=[_runs(tmp_path, op, 1)], work=str(tmp_path / "work"),
                        tree=tree, promote_after=600)
    lines = []
    for _ in range(3):
        promote.promote_soaked(args, lines.append, quiet=True)
    assert len(lines) == 1 and "is now held" in lines[0]


def test_a_upatch_no_process_runs_or_one_that_failed_is_not_promoted(tmp_path):
    tree, op = _observed_tree(tmp_path)
    mode, lines = _promote(tmp_path, tree, _report(tmp_path, {"loaded": [], "not_loaded": []}), 9999)
    assert mode == "observe" and "no process reports it loaded" in lines[0]
    tripped = {"loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256, "mode": "observe"}],
               "not_loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256,
                               "category": "breaker_tripped"}]}
    mode, lines = _promote(tmp_path, tree, _report(tmp_path, tripped), 9999)
    assert mode == "observe" and "breaker_tripped" in lines[0]


def test_the_observation_period_starts_when_a_process_runs_it_not_when_it_was_staged(tmp_path):
    """A service that comes up an hour after the upatch was published."""
    tree, op = _observed_tree(tmp_path)
    nobody = {"loaded": [], "not_loaded": []}
    runs = {"loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256, "mode": "observe"}],
            "not_loaded": []}
    observed = tmp_path / "work" / "observed.json"
    assert _promote(tmp_path, tree, _report(tmp_path, nobody), staged_ago=3600)[0] == "observe"
    mode, lines = _promote(tmp_path, tree, _report(tmp_path, runs), staged_ago=3600)
    assert mode == "observe" and "waits: 0s of 600s" in lines[0]
    since = json.loads(observed.read_text())["fix-1"]["since"]
    # Later checks do not start it again.
    assert _promote(tmp_path, tree, _report(tmp_path, runs))[0] == "observe"
    assert json.loads(observed.read_text())["fix-1"]["since"] == since
    # When every process that ran it is gone, the next one is observed from the start.
    assert _promote(tmp_path, tree, _report(tmp_path, nobody), observed_ago=700)[0] == "observe"
    assert "fix-1" not in json.loads(observed.read_text())
    assert _promote(tmp_path, tree, _report(tmp_path, runs))[0] == "observe"


def test_another_payload_under_the_same_id_is_observed_from_the_start(tmp_path):
    tree, op = _observed_tree(tmp_path)
    inv = _report(tmp_path, {"loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256,
                                         "mode": "observe"}], "not_loaded": []})
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "observed.json").write_text(json.dumps(
        {"fix-1": {"payload_sha256": "0" * 64, "since": 1.0}}))
    assert _promote(tmp_path, tree, inv)[0] == "observe"


def test_a_upatch_nobody_called_keeps_observing(tmp_path):
    tree, op = _observed_tree(tmp_path)
    mode, lines = _promote(tmp_path, tree, _runs(tmp_path, op, 0), observed_ago=99999, calls=0)
    assert mode == "observe" and "0 of 300 real calls" in lines[0]
    # The same while its module is not imported: there is nothing to go by.
    held = {"loaded": [], "not_loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256,
                                          "category": "pending"}]}
    mode, lines = _promote(tmp_path, tree, _report(tmp_path, held), observed_ago=99999)
    assert mode == "observe" and "module is not imported" in lines[0]


def test_enough_calls_do_not_shorten_the_time(tmp_path):
    tree, op = _observed_tree(tmp_path)
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 0, calls=10**6), observed_ago=100)[0] == "observe"


@pytest.mark.parametrize("by, ago, calls, mode", [
    ("time", 700, 0, "enforce"), ("time", 100, 10**6, "observe"),
    ("calls", 0, 300, "enforce"), ("calls", 99999, 299, "observe"),
    ("both", 700, 300, "enforce"), ("both", 700, 299, "observe"), ("both", 100, 300, "observe")])
def test_what_decides_can_be_chosen(tmp_path, by, ago, calls, mode):
    tree, op = _observed_tree(tmp_path)
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 0), observed_ago=ago, calls=calls, by=by)[0] == mode
    told = [notice["kind"] for notice in json_files.load(str(tmp_path / "work" / "notices.json"), [])]
    assert told == (["untested"] if mode == "enforce" and not calls else [])


@pytest.mark.parametrize("by", ["time", "calls", "both"])
def test_whatever_decides_one_refusal_holds_it(tmp_path, by):
    tree, op = _observed_tree(tmp_path)
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 1), observed_ago=99999, calls=10**6, by=by)[0] == "observe"


def test_calls_add_up_over_processes_and_restarts(tmp_path):
    tree, op = _observed_tree(tmp_path)
    _promote(tmp_path, tree, _runs(tmp_path, op, 0, calls=150), observed_ago=700, calls=0)
    mode, lines = _promote(tmp_path, tree, _runs(tmp_path, op, 0, calls=149, started=2.0))
    assert mode == "observe" and "299 of 300" in lines[0]
    # A report that is read twice, or that comes late with less, adds nothing.
    assert "299 of 300" in _promote(tmp_path, tree, _runs(tmp_path, op, 0, calls=100, started=2.0))[1][0]
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 0, calls=150, started=2.0))[0] == "enforce"


def test_calls_from_before_a_hold_do_not_count_after_it(tmp_path):
    tree, op = _observed_tree(tmp_path)
    inv = _runs(tmp_path, op, 1, calls=500)
    _promote(tmp_path, tree, inv, observed_ago=700)
    assert _resume(tmp_path, tree, inv, op)
    assert "0 of 300" in _promote(tmp_path, tree, inv, after=0)[1][0]
    assert _promote(tmp_path, tree, _runs(tmp_path, op, 1, calls=800), after=0)[0] == "enforce"


def test_a_upatch_that_failed_by_itself_is_held(tmp_path):
    tree, op = _observed_tree(tmp_path)
    mode, lines = _promote(tmp_path, tree, _runs(tmp_path, op, 0, faults=2), observed_ago=700)
    assert mode == "observe" and "is now held" in lines[0] and "failed by itself on 2" in lines[0]


def test_a_hold_written_by_an_earlier_build_still_holds(tmp_path):
    tree, op = _observed_tree(tmp_path)
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "held.json").write_text(json.dumps({"fix-1": {
        "payload_sha256": op.payload_sha256, "held": {"since": 1.0, "calls": 3}, "set_aside": {"a": 1}}}))
    mode, lines = _promote(tmp_path, tree, _runs(tmp_path, op, 0), observed_ago=700)
    assert mode == "observe" and "stays held" in lines[0] and "refused 3" in lines[0]


def test_model_stops_at_a_usage_limit_and_at_its_budget(monkeypatch, tmp_path):
    import subprocess
    import types

    from depend_shirudo_op.domain.case import ForgeError
    from depend_shirudo_op.infrastructure.models.claude_code import ClaudeCodeModel

    runs = []

    def fake_run(cmd, **kw):
        runs.append(cmd)
        return types.SimpleNamespace(stdout=json.dumps({
            "is_error": True, "result": "You've hit your 5-hour limit · resets 8:30pm"}), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    model = ClaudeCodeModel(cli="/bin/true")
    with pytest.raises(ForgeError) as e:
        model._call("s", "u", {})
    assert e.value.category == "model_quota" and len(runs) == 1   # no retry: it cannot help
    with pytest.raises(ForgeError):
        model._call("s", "u", {})
    assert len(runs) == 1                                         # and no further call at all

    capped = ClaudeCodeModel(cli="/bin/true")
    capped.budget = 0
    with pytest.raises(ForgeError, match="budget of 0 model calls"):
        capped._call("s", "u", {})
    assert len(runs) == 1


def test_scan_records_a_broken_case_but_retries_a_spent_allowance(tmp_path, monkeypatch, capsys):
    from depend_shirudo_op.domain.case import ForgeError

    class Model_:
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}
        exhausted = None

        def __init__(self, error):
            self.error = error

        def _call(self, system, user, schema):
            raise self.error

    (tmp_path / "inv.json").write_text('{"packages": []}')
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [FINDING])
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: "")
    for n, (error, outcome, kept) in enumerate([
            (ForgeError("limit reached", "model_quota"), "error", False),
            (ForgeError("oracle does not run", "case_broken"), "build_failed", True)]):
        monkeypatch.setattr(models, "make", lambda args, error=error: Model_(error))
        work = tmp_path / f"work{n}"
        args = scan_options(inventory=[str(tmp_path / "inv.json")], work=str(work))
        assert scan.run_pass(args, print) == 0
        assert f"summary  1 {outcome}" in capsys.readouterr().out
        assert os.path.exists(work / "state.json") is kept


def test_a_target_that_is_not_a_python_function_costs_no_oracle(tmp_path):
    """Triage reads a diff. Whether the function is there, and is Python, is
    checked against the installed release before a model writes anything."""
    wrong = dict(GUARD, target="vulnlib.files:no_such_function")
    model = Model(wrong, [])       # an oracle request would fail the test: none are queued
    record = builder.build(FINDING, str(tmp_path / "a"), model, sandbox.LocalRunner(),
                           example="", install=install, fetch=lambda url: PATCH)
    assert record["outcome"] == "build_failed" and "cannot be found there" in record["reason"]
    assert len(model.asked) == 1   # triage only
    builtin = dict(GUARD, target="vulnlib.files:os.getcwd")     # implemented in C
    record = builder.build(FINDING, str(tmp_path / "b"), Model(builtin, []), sandbox.LocalRunner(),
                           example="", install=install, fetch=lambda url: PATCH)
    assert record["outcome"] == "build_failed"


def test_excerpt_of_a_long_class_keeps_the_method_and_what_it_calls():
    source = ("def helper(x):\n    return x\n\n\ndef unrelated():\n    return 1\n\n\n"
              "class Big:\n    def __init__(self):\n        self.a = 1\n\n"
              + "".join(f"    def filler{n}(self):\n        return {n}\n\n" for n in range(40))
              + "    def used(self, v):\n        return helper(v)\n\n"
              "    def target(self, v):\n        return self.used(v)\n")
    text = excerpt(source, "Big.target", limit=600)
    assert "def target" in text and "def used" in text and "def __init__" in text
    assert "def helper" in text and "filler3" not in text and "unrelated" not in text


def _source_pass(tmp_path, monkeypatch, verdict, with_source=True, second_app_without_source=False):
    """One pass over one advisory whose module is imported, with an
    application that did (or did not) send its source."""
    asked = []

    class Triage:
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}
        exhausted = None

        def _call(self, system, user, schema):
            if "verdicts" in schema["properties"]:      # source triage, several at once
                asked.append(user)
                ids = re.findall(r"^## Advisory (\S+)", user, re.M)
                return {"verdicts": [
                    {"advisory": advisory_id, "verdict": verdict,
                     "reason": "the shop only opens images",
                     "entry": "POST /upload" if verdict == "reachable" else "", "route": ""}
                    for advisory_id in ids]}
            return GUARD

    sha = "ab" * 32
    inventory = tmp_path / "inventory"
    sources = tmp_path / "sources"
    inventory.mkdir(exist_ok=True)
    sources.mkdir(exist_ok=True)
    package = {"name": "vulnlib", "version": "1.4.1", "loaded": True,
               "modules": ["vulnlib", "vulnlib.files"]}
    (inventory / "shop-1.json").write_text(json.dumps({
        "service": "shop", "packages": [package], "source_sha256": sha if with_source else None}))
    if second_app_without_source:
        (inventory / "other-1.json").write_text(json.dumps({
            "service": "other", "packages": [package], "source_sha256": None}))
    (sources / (sha + ".json")).write_text(json.dumps({
        "sha256": sha, "files": {"app.py": "import vulnlib.files\nAPP_MARK = 1\n"}}))
    built = []
    monkeypatch.setattr(models, "make", lambda args: Triage())
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [
        dict(FINDING, modules=["vulnlib", "vulnlib.files"])])
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: "")
    monkeypatch.setattr(scan.Pass, "build", lambda self, item: built.append(item))
    args = scan_options(inventory=[str(inventory)], work=str(tmp_path / "work"),
                        sources=str(sources))
    assert scan.run_pass(args, print) == 0
    return asked, built


def test_source_triage_builds_nothing_for_a_function_the_application_never_reaches(
        tmp_path, monkeypatch, capsys):
    asked, built = _source_pass(tmp_path, monkeypatch, "unreachable")
    out = capsys.readouterr().out
    assert len(asked) == 1 and "APP_MARK" in asked[0] and not built
    assert "=> not_reachable: vulnlib.files:" in out and "is not reached by shop" in out
    assert not os.path.exists(tmp_path / "work" / "state.json")   # it waits, like an unloaded module
    results = json.load(open(tmp_path / "work" / "results.json"))
    assert next(iter(results.values()))["outcome"] == "not_reachable"

    # The answer is kept for this source: the next pass asks nothing.
    again, built = _source_pass(tmp_path, monkeypatch, "reachable")
    assert again == [] and not built


def test_source_triage_builds_when_reachable_or_unsure_and_keeps_the_route(
        tmp_path, monkeypatch, capsys):
    for n, verdict in enumerate(("reachable", "unsure")):
        asked, built = _source_pass(tmp_path / str(n), monkeypatch, verdict) \
            if (tmp_path / str(n)).mkdir() is None else None
        assert len(asked) == 1 and len(built) == 1
        assert built[0][1]["reach"][0]["verdict"] == verdict
    assert "source triage: reachable via POST /upload" in capsys.readouterr().out


def test_without_source_the_ordinary_triage_decides(tmp_path, monkeypatch):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    # No process sent its source: nothing is asked, the advisory is built.
    asked, built = _source_pass(tmp_path / "a", monkeypatch, "unreachable", with_source=False)
    assert asked == [] and len(built) == 1
    # One process that imports the module sent none: it is not guessed at.
    asked, built = _source_pass(tmp_path / "b", monkeypatch, "unreachable",
                                second_app_without_source=True)
    assert asked == [] and len(built) == 1


def test_source_triage_asks_about_a_packages_advisories_together():
    from depend_shirudo_op.application import reach

    source = {"sha256": "ab" * 32, "files": {"app.py": "import lib\n"}}
    applications = [{"service": "shop", "modules": {"lib", "lib.core"}, "source": source}]
    calls = []

    class Reader:
        def _call(self, system, user, schema):
            ids = re.findall(r"^## Advisory (\S+)", user, re.M)
            calls.append(ids)
            # The model forgets the last advisory it was asked about.
            return {"verdicts": [{"advisory": advisory_id, "verdict": "unreachable",
                                  "reason": "never called", "entry": "", "route": ""}
                                 for advisory_id in ids[:-1] or ids]}

    items = []
    for number in range(reach.BATCH + 2):
        finding = {"package": "lib", "version": "1.0",
                   "advisory": {"id": f"GHSA-{number}", "summary": "s", "details": "d"}}
        record = {"triage": {"target": "lib.core:parse", "reason": "the choke point"}}
        items.append((f"GHSA-{number}|lib==1.0", finding, record))
    kept = {}
    import threading
    verdicts = reach.verdicts_for(items, applications, kept, Reader(), threading.Lock(), 4)

    # Ten advisories, two calls: the source went out twice, not ten times.
    assert sorted(len(ids) for ids in calls) == [2, reach.BATCH]
    assert all(user_count == 1 for user_count in [1])
    answered = [verdicts[key][0]["verdict"] for key, _, _ in items]
    assert answered.count("unreachable") == reach.BATCH + 2 - 2
    assert answered.count("unsure") == 2                 # what the model left out is not a "no"
    assert len(kept) == reach.BATCH + 2

    # Everything is kept: asking again costs nothing.
    calls.clear()
    reach.verdicts_for(items, applications, kept, Reader(), threading.Lock(), 4)
    assert calls == []


def test_a_fix_for_modules_nobody_imported_is_set_aside_without_a_model(tmp_path, monkeypatch, capsys):
    diff = ("diff --git a/src/vulnlib/pdf.py b/src/vulnlib/pdf.py\n--- a/src/vulnlib/pdf.py\n"
            "+++ b/src/vulnlib/pdf.py\n@@ -1 +1 @@\n-x\n+y\n")
    assert advisories.modules_a_fix_touches(diff, ["vulnlib", "vulnlib.files"]) == ["vulnlib.pdf"]
    assert advisories.modules_a_fix_touches(diff, None) is None           # modules unknown
    assert advisories.modules_a_fix_touches("", ["vulnlib"]) is None      # no fix to read
    other = "diff --git a/docs/conf.py b/docs/conf.py\n"
    assert advisories.modules_a_fix_touches(other, ["vulnlib"]) is None   # cannot tell

    class NeverAsked:
        usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}
        exhausted = None

        def _call(self, system, user, schema):
            pytest.fail("a model was asked")

    monkeypatch.setattr(models, "make", lambda args: NeverAsked())
    monkeypatch.setattr(sandbox, "make", lambda args: sandbox.LocalRunner())
    monkeypatch.setattr(watch, "new_advisories", lambda *a, **k: [
        dict(FINDING, modules=["vulnlib", "vulnlib.files"])])
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: diff)
    args = scan_options(inventory=[str(tmp_path)], work=str(tmp_path / "work"))
    (tmp_path / "inv.json").write_text('{"packages": []}')
    assert scan.run_pass(args, print) == 0
    out = capsys.readouterr().out
    assert "target_not_loaded: the fix changes only vulnlib.pdf, which no process imported" in out
    # It waits, and the next pass does not fetch or ask again while the module stays unloaded.
    monkeypatch.setattr(upstream, "fix_diff", lambda advisory, fetch=None: pytest.fail("fetched again"))
    assert scan.run_pass(args, print) == 0


def test_manual_promotion_does_not_expire(tmp_path):
    tree, op = _observed_tree(tmp_path)
    inv = _report(tmp_path, {"loaded": [{"id": "fix-1", "payload_sha256": op.payload_sha256,
                                         "mode": "observe", "hits": 0}], "not_loaded": []})
    mode, _ = _promote(tmp_path, tree, inv, staged_ago=90 * 86400, after=None)
    assert mode == "observe"


def test_offline_copy_cannot_finish_observation(tmp_path):
    tree, op = _observed_tree(tmp_path)
    inv = _runs(tmp_path, op, 0, calls=300)
    os.utime(os.path.join(inv, "svc-1.json"), (1, 1))
    assert _promote(tmp_path, tree, inv, observed_ago=1000, calls=0)[0] == "observe"
    assert "fix-1" not in json.loads((tmp_path / "work/observed.json").read_text())


def test_old_inventory_cannot_supply_missing_calls_to_a_new_replica(tmp_path):
    tree, op = _observed_tree(tmp_path)
    inv = _runs(tmp_path, op, 0, calls=299)
    old = tmp_path / "inv/old.json"
    os.rename(os.path.join(inv, "svc-1.json"), old)
    os.utime(old, (1, 1))
    _runs(tmp_path, op, 0, calls=1, started=2.0)
    mode, lines = _promote(tmp_path, tree, inv, observed_ago=1000, calls=0)
    assert mode == "observe" and "1 of 300 real calls" in lines[0]
