"""Measure a signed synthetic guard over HTTP on a loopback server."""

import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import FunctionType

from pyshirudo.application import engine as runtime
from pyshirudo.errors import UpatchBlocked
from pyshirudo.infrastructure import swap
from pyshirudo.infrastructure.source import LocalDirSource
from pyshirudo_op.application import publish
from pyshirudo_op.infrastructure.signing import genkey
from pyshirudo_spec.trust import MLDSAVerifier


PAYLOAD = b"""def double(value):
    if value < 0:
        raise Blocked("synthetic negative input")
    return original(value)
"""


def double(value):
    return 2 * value


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        _, name, value = self.path.split("/")
        function = self.server.functions[name]
        try:
            status, body = 200, {"value": function(int(value))}
        except UpatchBlocked:
            status, body = 422, {"result": "rejected"}
        body["pid"] = os.getpid()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode("utf-8"))

    def log_message(self, _format, *_args):
        pass


def request(port, route, value):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", f"/{route}/{value}")
        response = connection.getresponse()
        return response.status, json.load(response)
    finally:
        connection.close()


def measure():
    policy_inputs = (-1, -3, -8)
    normal_inputs = (0, 1, 3, 6) * 6
    events = []
    with tempfile.TemporaryDirectory(prefix="pyshirudo-synthetic-") as work:
        key, public, key_fingerprint = genkey(Path(work) / "keys")
        tree = Path(work) / "tree"
        verifier = MLDSAVerifier([Path(public).read_bytes()])
        target = runtime.Engine(LocalDirSource(tree), verifier, emit=lambda event, **_: events.append(event))
        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            plain = FunctionType(double.__code__, double.__globals__)
            server.functions = {"plain": plain, "guarded": double}
            port = server.server_port
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                before = request(port, "guarded", 1)
                publish.add(tree, "synthetic-guard", f"{__name__}:double", PAYLOAD,
                            source_file=__file__, mode="observe", key=key, tree_id="synthetic-http")
                observing = target.reconcile()
                observe_responses = [request(port, "guarded", value) for value in policy_inputs]
                publish.promote(tree, "synthetic-guard", key=key)
                enforcing = target.reconcile()
                digest = hashlib.sha256((tree / "tree.json").read_bytes()).hexdigest()
                baseline = [request(port, "plain", value) for value in policy_inputs]
                guarded = [request(port, "guarded", value) for value in policy_inputs]
                normal = [(request(port, "plain", value), request(port, "guarded", value))
                          for value in normal_inputs]
                assert target.reconcile()["generation"] == enforcing["generation"]
                assert hashlib.sha256((tree / "tree.json").read_bytes()).hexdigest() == digest
            finally:
                server.shutdown()
                thread.join()
                publish.withdraw(tree, "synthetic-guard", key=key)
                target.reconcile()

    assert before[0] == 200
    assert observing["loaded"][0]["mode"] == "observe"
    assert enforcing["loaded"][0]["mode"] == "enforce"
    assert [status for status, _ in observe_responses] == [200] * len(policy_inputs)
    assert [status for status, _ in baseline] == [200] * len(policy_inputs)
    assert [status for status, _ in guarded] == [422] * len(policy_inputs)
    assert events.count("upatch_would_block") == len(policy_inputs)
    assert events.count("upatch_blocked") == len(policy_inputs)
    assert all(plain_result == guarded_result and plain_result[0] == 200
               for plain_result, guarded_result in normal)
    same_process = all(body["pid"] == before[1]["pid"] for _, body in observe_responses + guarded)
    assert same_process
    return {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "scope": "synthetic loopback HTTP input policy",
        "python": sys.version.split()[0],
        "runtime_sha256": hashlib.sha256(
            Path(runtime.__file__).read_bytes() + Path(swap.__file__).read_bytes()).hexdigest(),
        "observe_generation": observing["generation"],
        "enforce_generation": enforcing["generation"],
        "enforce_tree_sha256": digest,
        "signer_fingerprint": key_fingerprint,
        "observe_http_statuses": [status for status, _ in observe_responses],
        "baseline_http_statuses": [status for status, _ in baseline],
        "guarded_http_statuses": [status for status, _ in guarded],
        "observe_would_reject": events.count("upatch_would_block"),
        "baseline_accepted": len(baseline),
        "guarded_rejected": events.count("upatch_blocked"),
        "normal_pairs": len(normal),
        "normal_differences": sum(left != right for left, right in normal),
        "same_process": same_process,
    }


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
