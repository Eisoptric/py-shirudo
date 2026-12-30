"""Coordinator tests with isolated fixtures. No extra SDK, daemon or live Operator."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import rehearse
else:
    import rehearse


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.python = rehearse.ROOT / "python"
        context = patch.object(rehearse, "ROOT", self.root)
        context.start()
        self.addCleanup(context.stop)

    def runner(self, name, source):
        folder = self.root / name
        folder.mkdir()
        executable = folder / "run.sh"
        executable.write_text(
            f"#!{sys.executable}\nimport sys, os, time\n" + source + "\n", encoding="utf-8")
        executable.chmod(0o700)

    def test_shared_batch_and_separate_withdrawal(self):
        # Run two independent instances of the dependency-free reference fixture.
        # Watch exactly when each process gets its withdrawal, regardless of SDKs.
        for name in ("python", "node"):
            (self.root / name).symlink_to(self.python, target_is_directory=True)
        trace = []
        exchange = rehearse.exchange

        def record(group, command, *args):
            trace.append(([r.name for r in group], command))
            return exchange(group, command, *args)

        with patch.object(rehearse, "exchange", record):
            report = rehearse.rehearse(("cpython", "node"))
        self.assertEqual(report["schema"], 1)
        self.assertIsInstance(report["finished"], int)
        first, second = report["results"]
        self.assertEqual((first["runtime"], second["runtime"]), ("cpython", "node"))
        self.assertNotEqual(first["pid"], second["pid"])
        for row in report["results"]:
            self.assertTrue(row["verified"], row)
            self.assertEqual(row["checks"], rehearse.TOTAL_CHECKS)
            self.assertEqual(row["method_checks"], len(rehearse.METHOD_STEPS))
            self.assertIsNone(row["error"])
        start = trace.index((["python"], "APPLY 5 off 0 -"))
        end = trace.index((["node"], "APPLY 5 off 0 -"))
        self.assertIn((["node"], "CALL Red1"), trace[start + 1:end])

    def test_wrong_call_count_does_not_fail_healthy_peers_or_disclose_output(self):
        (self.root / "python").symlink_to(self.python, target_is_directory=True)
        self.runner("node", """
assert "DEPEND_SHIRUDO_REPORT_TOKEN" not in os.environ
input()
print("STATE 0 off", flush=True)
input()
print("private diagnostic", file=sys.stderr)
print("RESULT 0 pass 2", flush=True)
""")
        with patch.dict(os.environ, {"DEPEND_SHIRUDO_REPORT_TOKEN": "test-value"}):
            report = rehearse.rehearse(("node", "python"))
        wrong, ok = report["results"]
        self.assertTrue(ok["verified"], ok)
        self.assertFalse(wrong["verified"])
        self.assertEqual(wrong["checks"], 1)
        self.assertEqual(wrong["error"], "check 2: unexpected response")
        self.assertNotIn("private diagnostic", json.dumps(report))

    def test_bad_launchers_and_bounded_wait(self):
        self.runner("ruby", "input(); print('x'*4000,flush=True)")
        self.runner("node", "input(); time.sleep(45)")
        self.runner("jvm", "sys.exit(9)")
        with patch.object(rehearse, "STARTUP_TIMEOUT", 2.5):
            report = rehearse.rehearse(("ruby", "node", "jvm", "go"))
        oversized, stalled, broken, absent = report["results"]
        self.assertIn("unexpected response", oversized["error"])
        self.assertIn("timeout", stalled["error"])
        self.assertIn("runner", broken["error"])
        self.assertIsNone(absent["pid"])
        for row in report["results"]:
            self.assertFalse(row["verified"])
            if row["pid"]:
                with self.assertRaises(ChildProcessError):
                    os.waitpid(row["pid"], os.WNOHANG)

    def test_must_exit_successfully_after_quit(self):
        steps = [("STATE", "STATE 0 off"), *rehearse.STEPS, rehearse.WITHDRAW,
                 ("STATE", "STATE 5 off"), ("CALL Red1", "RESULT 5 pass 1"), *rehearse.FINISH]
        self.runner("node", f"""
for command, answer in {steps!r}:
    assert input() == command
    print(answer, flush=True)
sys.exit(1)
""")
        row, = rehearse.rehearse(("node",))["results"]
        self.assertFalse(row["verified"])
        self.assertEqual(row["error"], "unclean exit")

    def test_closed_runtime_allowlist(self):
        for names in ("", ",ruby", "rust,rust", "cpython,python", "../other", "node, ruby"):
            with self.subTest(names=names), self.assertRaises(argparse.ArgumentTypeError):
                rehearse.runtime_list(names)

    def test_atomic_report_preserves_previous_result_on_failure(self):
        path = self.root / "reports" / "latest.json"
        original = {"schema": 1, "finished": 42, "results": []}
        rehearse.save(path, original)
        with patch.object(os, "replace", side_effect=OSError), self.assertRaises(OSError):
            rehearse.save(path, {"schema": 2})
        self.assertEqual(json.loads(path.read_bytes()), original)
        self.assertEqual(list(path.parent.iterdir()), [path])
        self.assertEqual(path.stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
