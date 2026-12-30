"""Local R1 and method replacement rehearsal. Never contacts a running application.

One process per run.sh stays open from generation zero through withdrawal.
"pid" identifies that launcher on this host, not a production service or the
worker inside a container. Only fixed, synthetic examples are used.
"""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent
RUNTIMES = ("python", "node", "jvm", "go", "cpp", "rust", "beam", "dotnet", "ruby", "php")
STARTUP_TIMEOUT = 75
TURN_TIMEOUT = 5
BATCH_TIMEOUT = 140
MAX_COMPILERS = 3

# One captured price.total() calls the same low-level unit(7) throughout.
METHOD_STEPS = (
    ("MGET", "VALUE 7"),
    ("MSET 1 observe 1", "OK 1"),
    ("MGET", "VALUE 7"),
    ("MSET 2 enforce 1", "OK 2"),
    ("MGET", "VALUE 14"),
    ("MPIN", "HELD 2"),
    ("MSET 3 observe 2", "OK 3"),
    ("MGET", "VALUE 14"),
    ("MSET 4 enforce 2", "OK 4"),
    ("MGET", "VALUE 21"),
    ("MEND", "VALUE 14"),
    ("MEND", "ERROR"),
    ("MSET 4 off 0", "ERROR"),
    ("MSET 5 enforce 99", "ERROR"),
    ("MSET 5 enforce 0", "ERROR"),
    ("MSET 5 off 1", "ERROR"),
    ("MSET 2147483648 off 0", "ERROR"),
    ("MSET 5 bad 1", "ERROR"),
    ("MGET", "VALUE 21"),
    ("MSET 5 observe 1", "OK 5"),
    ("MGET", "VALUE 21"),
    ("MSET 6 enforce 1", "OK 6"),
    ("MGET", "VALUE 14"),
    ("MPIN", "HELD 6"),
    ("MSET 7 off 0", "OK 7"),
    ("MGET", "VALUE 7"),
    ("MEND", "VALUE 14"),
    ("MSTATE", "METHOD 7 off 0 0"),
    # A replica joining mid-observation receives the signed prior index.
    ("MSET 10 observe 2 1", "OK 10"),
    ("MSTATE", "METHOD 10 observe 2 1"),
    ("MGET", "VALUE 14"),
    ("MSET 11 observe 2 99", "ERROR"),
    ("MSTATE", "METHOD 10 observe 2 1"),
    ("MSET 11 off 0", "OK 11"),
    ("MGET", "VALUE 7"),
)

# Each command is a barrier across all currently healthy participants.
STEPS = (
    ("CALL Red1", "RESULT 0 pass 1"),
    ("APPLY 1 observe 6 Red", "OK 1"),
    ("CALL Red1", "RESULT 1 would_block 1"),
    ("CALL 星圖", "RESULT 1 pass 1"),         # exactly six UTF-8 bytes
    ("CALL 星圖x", "RESULT 1 would_block 1"),
    ("APPLY 2 enforce 6 Red", "OK 2"),
    ("CALL Red1", "RESULT 2 blocked 0"),
    ("CALL red1", "RESULT 2 pass 1"),
    ("CALL Blue1", "RESULT 2 pass 1"),
    ("CALL 星圖", "RESULT 2 pass 1"),
    ("CALL 星圖x", "RESULT 2 blocked 0"),
    ("BEGIN old1 Red1", "PIN 2"),
    ("BEGIN old2 Blue1", "PIN 2"),
    ("BEGIN old1 Blue1", "ERROR"),
    ("APPLY 3 enforce 8 Blue", "OK 3"),
    ("CALL Red1", "RESULT 3 pass 1"),
    ("CALL Blue1", "RESULT 3 blocked 0"),
    ("CALL 星圖x", "RESULT 3 pass 1"),
    ("END old1", "RESULT 2 blocked 0"),
    ("END old2", "RESULT 2 pass 1"),
    ("END old1", "ERROR"),
    ("APPLY 3 observe 6 Old", "ERROR"),
    ("APPLY 2 off 0 -", "ERROR"),
    ("APPLY 4 enforce 0 Red", "ERROR"),
    ("APPLY 4 enforce 4097 Red", "ERROR"),
    ("APPLY 04 enforce 8 Red", "ERROR"),
    ("APPLY 4 enforce 8 Red1", "ERROR"),
    ("APPLY 4 off 1 -", "ERROR"),
    ("APPLY 2147483648 enforce 8 Red", "ERROR"),
    ("STATE", "STATE 3 enforce"),
    ("CALL Blue1", "RESULT 3 blocked 0"),
    ("APPLY 4 enforce 6 Red", "OK 4"),        # restore A as a newer generation
    ("CALL Red1", "RESULT 4 blocked 0"),
    ("CALL Blue1", "RESULT 4 pass 1"),
    ("BEGIN last Red1", "PIN 4"),
    *METHOD_STEPS,
)
WITHDRAW = ("APPLY 5 off 0 -", "OK 5")
FINISH = (
    ("STATE", "STATE 5 off"),
    ("END last", "RESULT 4 blocked 0"),
    ("CALL Red1", "RESULT 5 pass 1"),
    ("CALL 星圖x", "RESULT 5 pass 1"),
    ("QUIT", "BYE"),
)
TOTAL_CHECKS = 1 + len(STEPS) + 3 + len(FINISH)


def runtime_list(raw):
    names = tuple("python" if x == "cpython" else x for x in raw.split(","))
    if len(set(names)) != len(names) or any(n not in RUNTIMES for n in names):
        raise argparse.ArgumentTypeError("choose distinct adapters from " + ",".join(RUNTIMES))
    return names


@dataclass
class Runner:
    name: str
    process: subprocess.Popen | None = None
    error: str | None = None
    checks: int = 0

    def start(self):
        # Do not inherit credentials or dynamically supplied code from the Operator.
        allowed = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "JAVA_HOME",
                   "CARGO_HOME", "RUSTUP_HOME", "DOTNET_ROOT", "GOCACHE")
        env = {k: os.environ[k] for k in allowed if k in os.environ}
        directory = ROOT / self.name
        try:
            self.process = subprocess.Popen(
                [str(directory / "run.sh")], cwd=directory, env=env, bufsize=0,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True)
        except OSError:
            self.error = "launcher unavailable"

    def fail(self, reason):
        if not self.error:
            self.error = f"check {self.checks + 1}: {reason}"

    def result(self):
        complete = self.error is None and self.checks == TOTAL_CHECKS
        return dict(runtime="cpython" if self.name == "python" else self.name,
                    verified=complete, method_checks=len(METHOD_STEPS) if complete else 0,
                    checks=self.checks, pid=self.process.pid if self.process else None,
                    error=self.error)


def exchange(group, command, answer, deadline, timeout=TURN_TIMEOUT):
    """One short write per process, then bounded concurrent reads under one deadline."""
    expected = (answer + "\n").encode("ascii")
    limit = min(deadline, time.monotonic() + timeout)
    with selectors.DefaultSelector() as poll:
        for runner in group:
            if runner.error:
                continue
            try:
                runner.process.stdin.write((command + "\n").encode("utf-8"))
                poll.register(runner.process.stdout, selectors.EVENT_READ, (runner, bytearray()))
            except OSError:
                runner.fail("runner closed")
        while poll.get_map():
            remaining = limit - time.monotonic()
            if remaining <= 0:
                for key in poll.get_map().values():
                    key.data[0].fail("timeout")
                break
            for key, _ in poll.select(remaining):
                runner, buf = key.data
                try:
                    chunk = os.read(key.fd, 256)
                except OSError:
                    chunk = b""
                buf.extend(chunk)
                if not chunk:
                    runner.fail("runner exited")
                elif not expected.startswith(buf):
                    runner.fail("unexpected response")
                elif buf != expected:
                    continue
                else:
                    runner.checks += 1
                poll.unregister(key.fd)


def stop_group(process, sig):
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        # Some sandboxes only permit signalling the immediate child.
        process.send_signal(sig)


def close(runners):
    """Release descriptors even when the batch is cancelled during compilation."""
    running = [r.process for r in runners if r.process is not None]
    for proc in running:
        proc.stdin.close()
        if proc.poll() is None:
            stop_group(proc, signal.SIGTERM)
    grace = time.monotonic() + 2
    for proc in running:
        try:
            proc.wait(timeout=max(0, grace - time.monotonic()))
        except subprocess.TimeoutExpired:
            stop_group(proc, signal.SIGKILL)
            proc.wait()
        proc.stdout.close()


def rehearse(names):
    names = runtime_list(",".join(names))
    runners = [Runner(n) for n in names]
    deadline = time.monotonic() + BATCH_TIMEOUT

    def step(group, pair):
        exchange(group, *pair, deadline)

    try:
        for pos in range(0, len(runners), MAX_COMPILERS):
            group = runners[pos:pos + MAX_COMPILERS]
            for r in group:
                if time.monotonic() < deadline:
                    r.start()
                else:
                    r.fail("batch timeout")
            exchange(group, "STATE", "STATE 0 off", deadline, STARTUP_TIMEOUT)
        for pair in STEPS:
            step(runners, pair)
        # Withdraw only one service. Its peers must still run A, not B or off.
        ready = [r for r in runners if not r.error]
        first, peers = ready[:1], ready[1:]
        step(first, WITHDRAW)
        step(first, ("STATE", "STATE 5 off"))
        step(first, ("CALL Red1", "RESULT 5 pass 1"))
        step(peers, ("STATE", "STATE 4 enforce"))
        step(peers, ("CALL Red1", "RESULT 4 blocked 0"))
        step(peers, WITHDRAW)
        for pair in FINISH:
            step(ready, pair)
        limit = min(deadline, time.monotonic() + TURN_TIMEOUT)
        for runner in ready:
            if runner.error:
                continue
            proc = runner.process
            proc.stdin.close()
            try:
                if proc.wait(timeout=max(0, limit - time.monotonic())):
                    runner.error = "unclean exit"
                else:
                    os.set_blocking(proc.stdout.fileno(), False)
                    if proc.stdout.read(1) != b"":
                        runner.error = "unexpected output after quit"
            except subprocess.TimeoutExpired:
                runner.error = "exit timeout"
    finally:
        close(runners)
    return dict(schema=1, finished=int(time.time()), results=[r.result() for r in runners])


def save(path, report):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
    try:
        with temp as fp:
            json.dump(report, fp, indent=2, allow_nan=False)
            fp.write("\n")
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtimes", type=runtime_list, default=RUNTIMES,
                        help="comma-separated adapter selection, default " + ",".join(RUNTIMES))
    parser.add_argument("--output", type=Path, required=True, help="atomic JSON report destination")
    args = parser.parse_args()

    def cancel(*_):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, cancel)
    report = rehearse(args.runtimes)
    save(args.output, report)
    return 0 if all(row["verified"] for row in report["results"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
