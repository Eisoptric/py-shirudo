"""Opt-in local conformance runner. No browser-selected commands, inputs, or paths."""

import json
import os
from pathlib import Path
import subprocess
import sys
import threading

from depend_shirudo_spec.adapter import RUNTIMES


class Lab:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.path = self.folder / "conformance.json"
        self.lock = threading.Lock()
        self.closing = False
        self.process = self.thread = self.error = None
        # The runner is available only from a source checkout explicitly opted in by its owner.
        source = Path(__file__).resolve().parents[4]
        runner = source / "adapters" / "rehearse.py"
        self.runner = runner if (os.getenv("DEPEND_SHIRUDO_ADAPTER_LAB") == "1"
                                 and (source / "op/src").is_dir() and runner.is_file()) else None

    def view(self):
        try:
            doc = json.loads(self.path.read_bytes())
            if doc["schema"] != 1 or type(doc["finished"]) not in (int, float):
                raise ValueError()
            results = {r["runtime"]: r for r in doc["results"] if r["runtime"] in RUNTIMES
                       and type(r["checks"]) is int and type(r["verified"]) is bool}
            finished = doc["finished"]
        except (ValueError, KeyError, OSError, TypeError):
            results, finished = {}, None
        with self.lock:
            status = dict(enabled=self.runner is not None and not self.closing,
                          running=self.thread is not None, finished=finished, error=self.error)
        rows = []
        for name in sorted(RUNTIMES):
            row = results.get(name, {})
            methods = row.get("method_checks", 0)
            if not row.get("verified") or type(methods) is not int or not 0 < methods <= row["checks"]:
                methods = 0
            rows.append(dict(runtime=name, verified=row.get("verified", False),
                             method_checks=methods,
                             checks=row.get("checks", 0), checked_at=finished if row else None))
        return status, rows

    def start(self):
        with self.lock:
            if not self.runner or self.closing:
                return 403, {"ok": False, "message": "lab_disabled"}
            if self.thread:
                return 409, {"ok": False, "message": "lab_busy"}
            self.folder.mkdir(parents=True, mode=0o700, exist_ok=True)
            self.error = None
            self.thread = threading.Thread(target=self._run, name="adapter-conformance", daemon=True)
            self.thread.start()
        return 202, {"ok": True}

    def _run(self):
        env = {k: os.environ[k] for k in ("PATH", "HOME", "JAVA_HOME", "LANG", "TMPDIR",
                                       "LC_ALL", "DOTNET_ROOT", "CARGO_HOME", "RUSTUP_HOME") if k in os.environ}
        error = None
        try:
            with self.lock:
                if self.closing:
                    return
                self.process = child = subprocess.Popen(
                    [sys.executable, "-IB", str(self.runner), "--output", str(self.path)],
                    env=env, cwd=self.runner.parent, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                code = child.wait(timeout=210)
                if code:
                    error = "incomplete" if code == 1 else "runner_failed"
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                error = "timeout"
        except OSError:
            error = "runner_failed"
        finally:
            with self.lock:
                self.process = self.thread = None
                self.error = error

    def close(self):
        with self.lock:
            self.closing = True
            thread = self.thread
            if self.process and self.process.poll() is None:
                self.process.terminate()
        if thread:
            thread.join(timeout=15)

