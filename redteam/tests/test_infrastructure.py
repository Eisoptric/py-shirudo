"""What the red team reads and keeps: the lock file, what a user gave it, its own scripts."""

import json
import socket
import threading
import time
import types

from pyshirudo_redteam.infrastructure import lockfile
from pyshirudo_redteam.infrastructure.storage import ScriptStore

def test_the_lock_is_read_as_exact_versions(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("# comment\nMail_Parser==4.5.0 \\\n    --hash=sha256:aa\n"
                    "jinja2==3.1.2 \\\n    --hash=sha256:bb\n    # via -r requirements.in\n")
    packages = lockfile.read_lock(str(lock))
    assert [(package.name, package.version) for package in packages] == [
        ("mail-parser", "4.5.0"), ("jinja2", "3.1.2")]


def test_the_source_folder_is_read_only_if_the_user_put_something_there(tmp_path):
    from pyshirudo_redteam.infrastructure import source_folder

    folder = tmp_path / "source"
    source_folder.prepare(str(folder))
    assert (folder / source_folder.NOTE_NAME).exists()
    assert source_folder.read(str(folder)) is None           # the note alone is not source

    (folder / "shop").mkdir()
    (folder / "shop" / "main.py").write_text("APP = 1\n")
    (folder / "shop" / "page.html").write_text("<p>hi</p>")
    (folder / "shop" / "logo.png").write_bytes(b"\x89PNG")
    (folder / ".git").mkdir()
    (folder / ".git" / "config.py").write_text("SECRET = 1\n")
    (folder / "venv").mkdir()
    (folder / "venv" / "lib.py").write_text("LIB = 1\n")
    source = source_folder.read(str(folder))
    assert sorted(source["files"]) == ["shop/main.py", "shop/page.html"]
    assert not source["truncated"] and len(source["sha256"]) == 64

    (folder / "shop" / "main.py").write_text("APP = 2\n")
    assert source_folder.read(str(folder))["sha256"] != source["sha256"]


def test_a_script_is_kept_only_for_the_source_it_was_written_against(tmp_path):
    scripts = ScriptStore(str(tmp_path / "external"))
    scripts.save("GHSA-a", "sha-1", "print('attack')", "nothing", "the plan")
    assert scripts.load("GHSA-a", "sha-1")["script"] == "print('attack')"
    assert scripts.load("GHSA-a", "sha-2") is None      # the application changed
    assert scripts.load("GHSA-b", "sha-1") is None


def test_the_probe_reads_a_published_api_description():
    from pyshirudo_redteam.infrastructure import probe

    description = {
        "info": {"title": "Shop"},
        "components": {"schemas": {"Order": {"type": "object", "properties": {
            "customer_id": {"type": "integer"},
            "lines": {"type": "array", "items": {"type": "object"}}}}}},
        "paths": {
            "/orders": {"post": {"summary": "New order", "requestBody": {"content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}},
            "/reports/{name}": {"get": {"parameters": [
                {"name": "name", "in": "path", "required": True, "schema": {"type": "string"}},
                {"name": "authorization", "in": "header", "schema": {"type": "string"}}]}},
            "/admin": {"delete": {"security": [{"bearer": []}]}}}}
    surface = probe.surface_from_description(description)
    by_name = {f"{e['method']} {e['path']}": e for e in surface["endpoints"]}
    assert surface["found_by"] == "api description" and surface["title"] == "Shop"
    assert by_name["POST /orders"]["body_fields"] == {"customer_id": "integer",
                                                      "lines": "array of object"}
    assert not by_name["POST /orders"]["wants_credentials"]
    assert by_name["GET /reports/{name}"]["wants_credentials"]      # an Authorization header
    assert by_name["DELETE /admin"]["wants_credentials"]            # a security rule


def test_what_the_guarded_copy_loaded_is_read_from_its_own_log():
    from pyshirudo_redteam.infrastructure.containers import ServiceCopies

    log = "\n".join([
        'INFO {"event": "engine_started", "service": "redteam"}',
        '{"event": "upatch_loaded", "id": "lib-fix", "mode": "observe", "fixes": ["GHSA-a", "CVE-1"]}',
        '{"event": "upatch_loaded", "id": "old", "mode": "enforce", "fixes": ["GHSA-old"]}',
        '{"event": "upatch_unloaded", "id": "lib-fix", "reason": "mode changed to enforce"}',
        '{"event": "upatch_loaded", "id": "lib-fix", "mode": "enforce", "fixes": ["GHSA-a", "CVE-1"]}',
        '{"event": "upatch_unloaded", "id": "old", "reason": "withdrawn"}',
        "not json at all"])
    copies = ServiceCopies(0, "an-image")
    copies.guarded_log = lambda: log
    assert copies.loaded_upatches() == {"GHSA-a": ("lib-fix", "enforce"),
                                        "CVE-1": ("lib-fix", "enforce")}


def test_other_kinds_of_lock_are_read_by_what_they_are():
    poetry = ('[[package]]\nname = "Jinja2"\nversion = "3.1.2"\n\n'
              '[[package]]\nname = "my_app"\nversion = "0.1.0"\nsource = { editable = "." }\n')
    assert [(p.name, p.version) for p in lockfile.from_text(poetry)] == [("jinja2", "3.1.2")]
    pipfile = '{"default": {"requests": {"version": "==2.31.0"}, "loose": {"version": ">=1"}},' \
              ' "develop": {"pytest": {"version": "==8.0.0"}}}'
    assert [(p.name, p.version) for p in lockfile.from_text(pipfile)] == [
        ("requests", "2.31.0"), ("pytest", "8.0.0")]
    frozen = "# pip freeze\nPillow==10.2.0\nuvicorn[standard]==0.30.0 ; python_version >= '3.8'\n-e .\n"
    assert [(p.name, p.version) for p in lockfile.from_text(frozen)] == [
        ("pillow", "10.2.0"), ("uvicorn", "0.30.0")]


def test_a_lock_that_pins_nothing_says_so(tmp_path):
    import pytest
    empty = tmp_path / "x.lock"
    empty.write_text("nothing here\n")
    with pytest.raises(lockfile.LockError):
        lockfile.read_lock(str(empty))


def test_a_model_cannot_pass_pip_anything_but_package_names():
    from pyshirudo_redteam.infrastructure import containers
    asked = ["pyjwt==2.8.0", "Pillow", "--index-url=http://evil", "git+https://x/y", "a b",
             "pkg; rm -rf /", "pyjwt==2.8.0"] + [f"p{n}" for n in range(20)]
    kept = containers.wanted_packages(asked)
    assert kept[:2] == ["pyjwt==2.8.0", "Pillow"] and len(kept) == containers.MOST_PACKAGES
    assert all(not name.startswith("-") and "/" not in name and " " not in name for name in kept)


def test_an_address_the_user_gave_is_reached_through_a_relay_by_the_right_name():
    from pyshirudo_redteam.infrastructure import containers
    host, port, as_host, _ = containers._route("https://shop.example.com/api")
    assert (host, port, as_host) == ("shop.example.com", 443, "shop.example.com")
    host, port, as_host, _ = containers._route("http://127.0.0.1:8770")
    assert (host, port, as_host) == (containers.THE_HOST, 8770, None)     # this machine
    host, port, as_host, _ = containers._route("10.0.0.5:8080")
    assert (host, port, as_host) == ("10.0.0.5", 8080, None)              # no name to keep
    import pytest
    with pytest.raises(containers.ContainerError):
        containers._route("ftp://x")


def test_a_service_in_a_container_here_is_reached_without_its_published_port(monkeypatch):
    from pyshirudo_redteam.infrastructure import containers

    shop = {"NetworkSettings": {
        "Ports": {"9000/tcp": None, "8770/udp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                  "8770/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]},
        "Networks": {"none": {"IPAddress": ""}, "shop_default": {"IPAddress": "172.20.0.2"}}}}
    asked = []

    def docker(*arguments, **named):
        asked.append(arguments)
        answer = {"ps": "abc\n" if "publish=8080" in arguments else "",
                  "inspect": json.dumps([shop])}
        return types.SimpleNamespace(stdout=answer.get(arguments[0], ""), returncode=0)

    monkeypatch.setattr(containers, "docker", docker)
    assert containers.published_at("http://127.0.0.1:8080/api") == ("shop_default", "172.20.0.2", 8770)
    assert containers.published_at("localhost:8081") is None        # not a container
    asked.clear()
    assert containers.published_at("https://shop.example.com:8080") is None
    assert asked == []                                              # not here: Docker is not asked


def _given(monkeypatch, direct, lost, result):
    """What ``GivenServices.attack`` makes of a run in which ``lost`` connections were lost."""
    from pyshirudo_redteam.infrastructure import containers

    logs = iter([3, 3 + lost])
    monkeypatch.setattr(containers, "relay_for",
                        lambda url, image: containers.Relay("rt-relay-x", "10.1.0.2", direct))
    monkeypatch.setattr(containers, "connections_lost",
                        lambda relay: next(logs) if relay else 0)
    monkeypatch.setattr(containers, "run_attack", lambda script, **named: (result, "output"))
    given = containers.GivenServices(1, "python", plain_url="http://127.0.0.1:1",
                                     guarded_url="http://127.0.0.1:2")
    return given.attack("script", given.guarded)


def test_a_run_during_which_the_way_to_the_service_failed_has_no_result(monkeypatch):
    seen = {"exploited": True, "evidence": "/health did not answer"}
    assert _given(monkeypatch, direct=False, lost=0, result=seen) == (seen, "output")
    result, output = _given(monkeypatch, direct=False, lost=2, result=seen)
    assert result is None and "2 connection(s)" in output[-200:]       # what a report shows of it
    # "Stopped" is worth as little then: the attack may never have arrived.
    assert _given(monkeypatch, direct=False, lost=1, result=dict(seen, exploited=False))[0] is None
    # A container reached directly that takes no connection is itself what is stuck.
    assert _given(monkeypatch, direct=True, lost=2, result=seen) == (seen, "output")


def test_the_relay_says_what_it_lost_and_does_not_hold_up_the_others(monkeypatch, capsys):
    from pyshirudo_redteam.infrastructure import containers, relay

    assert relay.LOST == containers.LOST
    service = socket.create_server(("127.0.0.1", 0))
    threading.Thread(target=_echo, args=(service,), daemon=True).start()
    really, tries, let_go = socket.create_connection, [], threading.Event()

    def slow_once(address, timeout=None):
        if address == ("the-service", 1):
            tries.append(timeout)
            if len(tries) == 1:
                let_go.wait(5)
                raise TimeoutError("timed out")
            address = service.getsockname()
        return really(address, timeout)

    monkeypatch.setattr(relay.socket, "create_connection", slow_once)
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    threading.Thread(target=relay.serve, args=(port, "the-service", 1), daemon=True).start()
    for _ in range(50):
        try:
            first = really(("127.0.0.1", port), 5)
            break
        except ConnectionRefusedError:
            time.sleep(0.05)
    first.sendall(b"one")
    while not tries:
        time.sleep(0.01)
    with really(("127.0.0.1", port), 5) as second:      # the first is still waiting
        second.sendall(b"two")
        assert second.recv(10) == b"two"
    let_go.set()
    assert first.recv(10) == b"one"                     # it was tried once more
    first.close()
    assert tries[0] == relay.PATIENCE
    assert capsys.readouterr().out.count(relay.LOST) == 1

    def refuse(address, timeout=None):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(relay.socket, "create_connection", refuse)
    assert relay.connect("gone", 1) is None             # an answer, not a loss
    assert relay.LOST not in capsys.readouterr().out


def _echo(service):
    while True:
        client, _ = service.accept()
        with client:
            client.sendall(client.recv(100))


def test_the_fixed_release_is_read_from_the_advisory_for_this_package_only():
    from pyshirudo_redteam.infrastructure import osv

    record = {"id": "GHSA-a", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "Mail_Parser"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.1.4"}]},
                    {"type": "GIT", "events": [{"fixed": "0123abc"}]}]},
        {"package": {"ecosystem": "PyPI", "name": "another"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9.9"}]}]},
        {"package": {"ecosystem": "npm", "name": "mail-parser"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "7.0.0"}]}]}]}
    assert osv.fixed_releases(record, "mail-parser") == ["4.1.4"]
    assert osv.fixed_releases({"id": "GHSA-b"}, "mail-parser") == []


def test_only_a_pinned_release_reaches_the_build_of_a_fixed_copy():
    from pyshirudo_redteam.infrastructure import containers

    # Refused before Docker is asked anything: the version comes from a database.
    for package, version in (("lib", ""), ("lib", "1.0 --index-url=http://evil"),
                             ("lib\nRUN id", "1.0"), ("lib", '1.0"]\nRUN ["id')):
        tag, problem = containers.fixed_image("an-image", package, version)
        assert tag is None and "not a release pip can be given" in problem
    assert containers.fixed_image("an image\nUSER 0", "lib", "1.0")[0] is None


def test_what_worked_on_the_fixed_release_too_is_kept_without_its_script(tmp_path):
    scripts = ScriptStore(str(tmp_path / "external"))
    scripts.save("GHSA-a", "sha-1", None, "nothing", "the plan",
                 rejected={"fixed_release": "lib 1.1", "evidence": "seen", "attempts": 2})
    assert scripts.load("GHSA-a", "sha-1")["rejected"]["fixed_release"] == "lib 1.1"
    assert scripts.working_script("GHSA-a") is None     # nothing for a box that knows more to reuse
    scripts.save("GHSA-a", "sha-1", "print('attack')", "nothing", "the plan", rejected={"x": 1})
    assert "rejected" not in scripts.load("GHSA-a", "sha-1")
