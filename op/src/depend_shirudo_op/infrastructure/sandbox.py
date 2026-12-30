"""Run the harness on a candidate, in a container with nothing to reach.

The candidate is model-written code. It runs only here: no network, a
read-only root, no capabilities, an unprivileged user, and limits on
memory, CPU, processes and time.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import uuid

from depend_shirudo_op.domain.case import ForgeError
from depend_shirudo_op.infrastructure.compare import PAYLOAD_TIMEOUT
from depend_shirudo_op.infrastructure.harness import CALL_TIMEOUT, MARKER



def _source_of(package):
    """The directory an installed package is imported from, found without
    importing it."""
    found = importlib.util.find_spec(package)
    if found is None or not found.origin:
        raise ForgeError(f"{package} is not installed next to the operator", "sandbox_failed")
    return os.path.dirname(os.path.dirname(os.path.abspath(found.origin)))


# A candidate has to be loaded the way a target would load it, so the harness
# runs with the target's engine beside it. The operator itself never imports
# that engine: it is handed to the sandbox as files.
_OP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_ENGINE = _source_of("depend_shirudo")
_SPEC = _source_of("depend_shirudo_spec")
_IN_SANDBOX = ["-e", "PYTHONPATH=/opt/op:/opt/engine:/opt/spec", "-e", "PYTHONDONTWRITEBYTECODE=1",
               "-v", f"{_OP}:/opt/op:ro", "-v", f"{_ENGINE}:/opt/engine:ro",
               "-v", f"{_SPEC}:/opt/spec:ro"]
_ON_THE_HOST = os.pathsep.join((_OP, _ENGINE, _SPEC))


def _parse(stdout, stderr, what):
    for line in reversed(stdout.splitlines()):
        if line.startswith(MARKER):
            result = json.loads(line[len(MARKER):])
            if "harness_error" in result:
                raise ForgeError(f"the case does not run: {result['harness_error']}", "case_broken")
            return result
    tail = (stderr or stdout).strip().splitlines()[-3:]
    raise ForgeError(f"{what} produced no result: {' | '.join(tail)}", "sandbox_failed")


def _time_for(payloads, at_least, compare=False):
    """Seconds a run may take: every payload is run twice, and each call may
    use all of its own time. An exploit that hangs the target is a payload
    like any other, so a run full of them must not be cut short. A call that
    crashed is made again, which ends at the next crash: seldom more than once."""
    calls = 2 * sum(len(group) for group in payloads.values())
    if compare:
        return max(at_least, 30 + calls / 2 * PAYLOAD_TIMEOUT)
    return max(at_least, 30 + calls * (CALL_TIMEOUT + 0.5))


def _job(case, patch, payloads, root, oracle, patch_target=None, compare=False, originals=None):
    return {"id": case.id, "target": case.target, "patch": patch, "payloads": payloads,
            "root": root, "pythonpath": case.pythonpath, "oracle": oracle,
            "target_optional": getattr(case, "target_optional", False),
            # Where the candidate is loaded, when not on the case's own target.
            "patch_target": patch_target,
            # Compare the function with and without the candidate, call by call.
            "compare": compare,
            # Outcomes without the candidate that are known already.
            "originals": originals}


class DockerSandbox:
    name = "docker"
    reuses_originals = True

    def __init__(self, image="python:3.12-slim", timeout=120):
        self.image = image
        self.timeout = timeout

    def run(self, case, patch, payloads, patch_target=None, compare=False, originals=None):
        oracle = os.path.join("/work", case.rel_dir, "oracle.py")
        name = "depend-shirudo-forge-" + uuid.uuid4().hex[:12]
        limit = _time_for(payloads, self.timeout, compare)
        with tempfile.TemporaryDirectory(prefix="depend-shirudo-job-") as jobdir:
            os.chmod(jobdir, 0o755)
            path = os.path.join(jobdir, "job.json")
            with open(path, "w", encoding="utf-8") as file:
                json.dump(_job(case, patch, payloads, "/work", oracle, patch_target, compare,
                               originals), file)
            os.chmod(path, 0o644)
            cmd = [
                "docker", "run", "--rm", "--name", name,
                "--network=none", "--read-only", "--tmpfs", "/tmp:rw,size=64m",
                "--cap-drop=ALL", "--security-opt", "no-new-privileges",
                "--user", "65534:65534", "--pids-limit", "64", "--memory", "256m", "--cpus", "1",
                *_IN_SANDBOX,
                "-v", f"{case.root}:/work:ro",
                "-v", f"{jobdir}:/job:ro",
                self.image, "python", "-m", "depend_shirudo_op.infrastructure.harness", "/job/job.json",
            ]
            try:
                done = subprocess.run(cmd, capture_output=True, text=True, timeout=limit)
            except subprocess.TimeoutExpired:
                subprocess.run(["docker", "kill", name], capture_output=True)
                raise ForgeError(f"the sandbox ran longer than {limit:.0f}s", "sandbox_timeout") from None
            except FileNotFoundError:
                raise ForgeError("docker was not found", "sandbox_failed") from None
        return _parse(done.stdout, done.stderr, "the sandbox")


    def probe(self, root, pythonpath, target):
        """Why ``target`` cannot be patched in the release under ``root``, or None."""
        name = "depend-shirudo-probe-" + uuid.uuid4().hex[:12]
        with tempfile.TemporaryDirectory(prefix="depend-shirudo-job-") as jobdir:
            os.chmod(jobdir, 0o755)
            path = os.path.join(jobdir, "job.json")
            with open(path, "w", encoding="utf-8") as file:
                json.dump({"probe": True, "root": "/work", "pythonpath": pythonpath,
                           "target": target}, file)
            os.chmod(path, 0o644)
            cmd = ["docker", "run", "--rm", "--name", name, "--network=none", "--read-only",
                   "--tmpfs", "/tmp:rw,size=64m", "--cap-drop=ALL", "--security-opt",
                   "no-new-privileges", "--user", "65534:65534", "--pids-limit", "64",
                   "--memory", "256m", "--cpus", "1",
                   *_IN_SANDBOX,
                   "-v", f"{os.path.abspath(root)}:/work:ro", "-v", f"{jobdir}:/job:ro",
                   self.image, "python", "-m", "depend_shirudo_op.infrastructure.harness", "/job/job.json"]
            try:
                done = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                subprocess.run(["docker", "kill", name], capture_output=True)
                return "importing its module did not finish"
        return _parse(done.stdout, done.stderr, "the sandbox")["probe"]


class LocalRunner:
    """Runs the harness as a plain subprocess, with NO isolation. For tests
    with hand-written patches; never for model output."""

    name = "local-unsandboxed"
    reuses_originals = True

    def run(self, case, patch, payloads, patch_target=None, compare=False, originals=None):
        with tempfile.TemporaryDirectory(prefix="depend-shirudo-job-") as jobdir:
            job = _job(case, patch, payloads, case.root, case.oracle_path, patch_target, compare,
                       originals)
            job["workdir"] = os.path.join(jobdir, "case")
            path = os.path.join(jobdir, "job.json")
            with open(path, "w", encoding="utf-8") as file:
                json.dump(job, file)
            env = dict(os.environ, PYTHONPATH=_ON_THE_HOST, PYTHONDONTWRITEBYTECODE="1")
            done = subprocess.run([sys.executable, "-m", "depend_shirudo_op.infrastructure.harness", path],
                               capture_output=True, text=True, env=env,
                               timeout=_time_for(payloads, 120, compare))
        return _parse(done.stdout, done.stderr, "the harness")


def _local_probe(self, root, pythonpath, target):
    with tempfile.TemporaryDirectory(prefix="depend-shirudo-job-") as jobdir:
        path = os.path.join(jobdir, "job.json")
        with open(path, "w", encoding="utf-8") as file:
            json.dump({"probe": True, "root": os.path.abspath(root), "pythonpath": pythonpath,
                       "target": target}, file)
        env = dict(os.environ, PYTHONPATH=_ON_THE_HOST, PYTHONDONTWRITEBYTECODE="1")
        done = subprocess.run([sys.executable, "-m", "depend_shirudo_op.infrastructure.harness", path],
                           capture_output=True, text=True, timeout=120, env=env)
    return _parse(done.stdout, done.stderr, "the harness")["probe"]


LocalRunner.probe = _local_probe


def make(args):
    """The runner the command-line options ask for."""
    if getattr(args, "no_sandbox", False):
        print("warning: --no-sandbox runs the candidate on this machine with no isolation",
              file=sys.stderr)
        return LocalRunner()
    return DockerSandbox(image=args.image)
