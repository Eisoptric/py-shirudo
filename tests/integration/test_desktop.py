"""The connection from a Docker Desktop Target to a loopback operator."""

import base64
from contextlib import contextmanager
import hashlib
import shutil
import socket
import ssl
import subprocess
import threading
from types import SimpleNamespace
import urllib.error
import urllib.request

import pytest

import depend_shirudo
from depend_shirudo import boot
from depend_shirudo.interface.cli import cmd_bundle
from depend_shirudo_op.application.options import Options
from depend_shirudo_op.application import publish
from depend_shirudo_op.infrastructure import signing
from depend_shirudo_op.interface.cli import options_from_environment
from depend_shirudo_op.interface import service
from depend_shirudo_op.interface.service import desktop
from depend_shirudo_spec import transport

PRICE = b"""def price(quantity):
    if quantity < 0:
        raise Blocked("negative quantity")
    return original(quantity)
"""
DIGEST = hashlib.sha256(PRICE).hexdigest()


@contextmanager
def running(path, docker_port=0):
    op, httpd = service.start(Options(data=str(path), no_scan=True,
                                      listen="127.0.0.1:0", docker_port=docker_port))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield op, httpd, dict(line.split("=", 1) for line in (path / "target.env").read_text().splitlines())
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()
        op.lock_file.close()


def test_desktop_port_and_cli_defaults(monkeypatch):
    monkeypatch.delenv("DEPEND_SHIRUDO_OP_DOCKER_PORT", raising=False)
    monkeypatch.delenv("DEPEND_SHIRUDO_OP_LISTEN", raising=False)
    monkeypatch.setattr(desktop.sys, "platform", "darwin")
    assert desktop.port_for(options_from_environment()) == 8781
    monkeypatch.setattr(desktop.sys, "platform", "linux")
    assert desktop.port_for(options_from_environment()) is None
    monkeypatch.setenv("DEPEND_SHIRUDO_OP_DOCKER_PORT", "9123")
    assert desktop.port_for(options_from_environment()) == 9123
    monkeypatch.setenv("DEPEND_SHIRUDO_OP_DOCKER_PORT", "off")
    assert desktop.port_for(options_from_environment()) is None
    monkeypatch.setenv("DEPEND_SHIRUDO_OP_DOCKER_PORT", "65536")
    with pytest.raises(SystemExit):
        options_from_environment()


def test_desktop_settings_survive_restart_and_can_be_disabled(tmp_path):
    with running(tmp_path) as (op, httpd, env):
        assert httpd.server_address[0] == httpd.targets.server_address[0] == "127.0.0.1"
        assert boot._operator(env.get, False) == (f"http://127.0.0.1:{httpd.server_port}", None)
        assert op.admin_token not in env.values()
        assert (tmp_path / "target.env").stat().st_mode & 0o077 == 0
        leaf = env["DEPEND_SHIRUDO_DOCKER_CERT"]
        assert b"PRIVATE KEY" not in base64.b64decode(leaf)
        assert (tmp_path / "keys/docker-tls.pem").stat().st_mode & 0o077 == 0
        port = httpd.targets.server_port
    with running(tmp_path, port) as (_, _, current):
        assert current["DEPEND_SHIRUDO_DOCKER_CERT"] == leaf
        assert current["DEPEND_SHIRUDO_DOCKER_OP_URL"] == env["DEPEND_SHIRUDO_DOCKER_OP_URL"]
    with running(tmp_path, -1) as (_, httpd, local):
        assert httpd.targets is None and "DEPEND_SHIRUDO_DOCKER_CERT" not in local
        assert "DEPEND_SHIRUDO_DOCKER_OP_URL" not in local


def test_desktop_tls_and_route_separation(tmp_path, monkeypatch):
    resolve = socket.getaddrinfo

    def local(host, *args, **kwargs):
        return resolve("127.0.0.1" if host == desktop.HOST else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    with running(tmp_path) as (op, _, env):
        url, context = boot._operator(env.get, True)
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        for path, body in (("/", None), ("/api/state", None), ("/api/settings", b"{}")):
            request = urllib.request.Request(url + path, data=body, headers={
                "Authorization": "Bearer " + op.admin_token, "X-Depend-Shirudo": "dashboard"})
            with pytest.raises(urllib.error.HTTPError) as error:
                transport.send(request, 3, desktop_tls=context)
            assert error.value.code == 404
        bad = tmp_path / "other"
        (bad / "keys").mkdir(parents=True)
        _, wrong_cert = signing.desktop_certificate(bad, desktop.HOST)
        _, wrong_tls = boot._operator(dict(env, DEPEND_SHIRUDO_DOCKER_CERT=wrong_cert).get, True)
        with pytest.raises(urllib.error.URLError) as error:
            transport.send(urllib.request.Request(url + "/tree/tree.json"), 3, desktop_tls=wrong_tls)
        assert isinstance(error.value.reason, ssl.SSLCertVerificationError)
        with pytest.raises(ValueError):
            transport.send(urllib.request.Request("https://example.invalid"), 3, desktop_tls=context)
        with pytest.raises(ValueError, match="certificate"):
            boot._operator(dict(env, DEPEND_SHIRUDO_DOCKER_CERT="").get, True)
        remote = dict(env, DEPEND_SHIRUDO_OP_URL="https://remote.example")
        assert boot._operator(remote.get, True) == ("https://remote.example", None)


def test_readiness_requires_signed_expected_guard_and_mode(monkeypatch):
    state = {"verifier": "ml-dsa-87", "generation": 1,
             "loaded": [{"id": "quantity", "mode": "observe", "payload_sha256": DIGEST}]}
    monkeypatch.setattr(depend_shirudo, "status", lambda: state)
    ready = depend_shirudo.wait_for_enforcement
    assert not ready("quantity", DIGEST, 0)
    state["loaded"][0]["mode"] = "enforce"
    assert not ready("quantity", "0" * 64, 0)
    assert not ready("other", DIGEST, 0)
    assert ready("quantity", DIGEST, 0)
    state["verifier"] = "unsigned"
    assert not ready("quantity", DIGEST, 0)


@pytest.mark.parametrize("report", ["http", "off"])
def test_docker_desktop_signed_guard_and_reporting(tmp_path, report):
    """Exercise real Docker DNS, automatic boot, signed tree, enforcement and report."""
    if not shutil.which("docker"):
        pytest.skip("Docker Desktop required")
    info = subprocess.run(["docker", "info", "--format", "{{.OperatingSystem}}"],
                          capture_output=True, text=True, timeout=20)
    if info.returncode or "Docker Desktop" not in info.stdout:
        pytest.skip("Docker Desktop required for host.docker.internal to reach loopback")
    runtime = tmp_path / "runtime"
    cmd_bundle(SimpleNamespace(out=runtime))
    (runtime / "orders.py").write_text("def price(quantity):\n    return 5 * quantity\n")
    code = f"""
import depend_shirudo
from orders import price
from depend_shirudo.errors import UpatchBlocked
if not depend_shirudo.wait_for_enforcement("quantity", "{DIGEST}", timeout=12):
    raise RuntimeError("target is not protected")
assert price(3) == 15
try:
    price(-1)
except UpatchBlocked:
    print("guard blocked negative quantity")
else:
    raise RuntimeError("guard did not enforce")
import time
time.sleep(1)
"""
    with running(tmp_path / "op") as (op, _, env):
        publish.add(op.tree_dir, "quantity", "orders:price", PRICE, mode="observe", key=op.args.key)
        publish.promote(op.tree_dir, "quantity", key=op.args.key)
        command = ["docker", "run", "--rm", "--read-only", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--user=65534:65534", "--pull=never",
                   "--env-file", str(tmp_path / "op/target.env"), "-e", f"DEPEND_SHIRUDO_REPORT={report}",
                   "-v", f"{runtime}:/runtime:ro", "-e", "PYTHONPATH=/runtime",
                   "-e", "DEPEND_SHIRUDO_INTERVAL=0.15", "-e", "DEPEND_SHIRUDO_SERVICE=preview-orders",
                   "-e", "PYTHONDONTWRITEBYTECODE=1", "python:3.12-slim", "python", "-c", code]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr.replace(env["DEPEND_SHIRUDO_REPORT_TOKEN"], "[redacted]")
        assert "guard blocked negative quantity" in result.stdout
        if report == "off":
            assert not op.targets
            return
        target, = op.targets.values()
        assert target["service"] == "preview-orders"
        patch, = target["upatches"]
        assert patch["mode"] == "enforce" and patch["payload_sha256"] == DIGEST and patch["hits"] == 1
        assert any(e["event"] == "upatch_blocked" for e in op.events)
