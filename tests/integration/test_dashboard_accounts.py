"""Dashboard login and read-only authorization in a local, disposable replica."""

import json
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
import threading

import pytest

from depend_shirudo_op.interface.service import handler
from depend_shirudo_op.interface.service.accounts import DashboardAccounts


@pytest.fixture
def dashboard(monkeypatch):
    for key in ('DEPEND_SHIRUDO_OP_ADMIN_PASSWORD', 'DEPEND_SHIRUDO_OP_GUEST_PASSWORD'):
        monkeypatch.delenv(key, raising=False)
    settings = []
    state = dict(now=1, started=1, deployment={}, packages=[], counts={}, history=[], passes=[],
                 usage_total={}, tree={}, operator=dict(data="/private/sample", key="private", version="test"),
                 events=[dict(detail="private", event="start")], settings=dict(endpoint="private"),
                 scan=dict(log=["private"]), targets=[], advisories=[], adapters={"lab": {"enabled":True}})
    op = SimpleNamespace(accounts=DashboardAccounts.configured("fixture-admin", demo=True),
                         admin_token="fixture-admin", state=lambda replica: state,
                         save_settings=settings.append, public_settings=lambda: {},
                         replica=lambda instance: {"packages": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(op))
    thread = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=.05))
    thread.start()

    browser_cookies = SimpleCookie()

    def request(path, body=None, session=None, *, browser=False):
        headers={"X-Depend-Shirudo":"dashboard", "Content-Type":"application/json"}
        if browser:
            path="dashboard/"+path
            headers["Cookie"]="; ".join(f"{c.key}={c.value}" for c in browser_cookies.values() if c.value)
        if session:
            headers["Authorization"]="Bearer "+session
        conn=HTTPConnection("127.0.0.1", server.server_port,timeout=4)
        try:
            conn.request("GET" if body is None else "POST", "/api/"+path,
                         None if body is None else json.dumps(body), headers)
            response=conn.getresponse()
            if browser and response.getheader("Set-Cookie"):
                browser_cookies.load(response.getheader("Set-Cookie"))
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    request.cookies = browser_cookies
    request.accounts = op.accounts
    try:
        yield request, settings
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_role_separation_and_logout(dashboard):
    request, changes = dashboard
    assert request("state")[0] == 401
    tokens = {}
    for name in ("guest","admin"):
        status, result=request("login", dict(username=name,password=name))
        assert status == 200 and result["ok"]
        tokens[name]=result["session"]
        status, state=request("state", session=tokens[name])
        assert status == 200 and state["viewer"]["role"]==name
        assert tokens[name] not in json.dumps(state)
        assert state["adapters"]["lab"]["enabled"] == (name=="admin")
        assert ("private" in json.dumps(state)) == (name=="admin")
    guest,admin=tokens["guest"],tokens["admin"]
    assert guest != admin
    assert request("replica/example",session=guest)[0] == 200
    assert request("case/example",session=guest)[0] == 403
    assert request("settings",{},guest)[0] == 403 and not changes
    assert request("settings",{},admin)[0] == 200 and changes==[{}]
    assert request("logout",{},admin)[0]==200
    assert request("state",session=admin)[0]==401
    assert request("state",session=guest)[0]==200
    assert request("logout",{},guest)[0]==200
    assert request("state",session=guest)[0]==401
    assert request("state",session="fixture-admin")[0]==200


def test_regular_operator_has_no_demo_passwords(monkeypatch):
    for key in ('DEPEND_SHIRUDO_OP_ADMIN_PASSWORD','DEPEND_SHIRUDO_OP_GUEST_PASSWORD'):
        monkeypatch.delenv(key, raising=False)
    accounts=DashboardAccounts.configured("dedicated-fixture-password")
    assert not accounts.login("admin","admin")
    assert not accounts.login("guest","guest")
    accounts.TTL=0
    token=accounts.login("admin","dedicated-fixture-password")
    assert token and accounts.role(token) is None


def test_configuration_overrides_both_sample_accounts(monkeypatch):
    monkeypatch.setenv('DEPEND_SHIRUDO_OP_ADMIN_PASSWORD','admin-test-account')
    monkeypatch.setenv('DEPEND_SHIRUDO_OP_GUEST_PASSWORD','guest-test-account')
    accounts=DashboardAccounts.configured("fixture",demo=True)
    assert not accounts.login("guest","guest")
    assert accounts.role(accounts.login("guest","guest-test-account"))=="guest"
    assert accounts.role(accounts.login("admin","admin-test-account"))=="admin"


@pytest.mark.parametrize("name", ["guest", "admin"])
def test_browser_session_refresh_and_logout(dashboard, name):
    request, settings = dashboard
    assert request("session", browser=True) == (200, {"authenticated": False})
    assert request("login", dict(username=name, password=name), browser=True) == (200, {"ok": True})
    cookie, = request.cookies.values()
    assert cookie["httponly"] and cookie["samesite"] == "Strict"
    assert cookie["path"] == "/api/dashboard/"
    assert int(cookie["max-age"]) == request.accounts.TTL
    assert request("session", browser=True) == (200, {"authenticated": True})
    for _ in range(2):
        status, state = request("state", browser=True)
        assert status == 200 and state["viewer"]["role"] == name
    assert request("logout", {}, browser=True) == (200, {"ok": True})
    assert not request.cookies[cookie.key].value
    assert request.cookies[cookie.key]["max-age"] == "0"
    assert request("session", browser=True) == (200, {"authenticated": False})
    assert request("state", browser=True)[0] == 401
    assert settings == []


def test_browser_expiry_preserves_login_boundary(dashboard):
    request, _ = dashboard
    request.accounts.TTL = 0
    assert request("login", dict(username="guest", password="guest"), browser=True)[0] == 200
    assert request("session", browser=True) == (200, {"authenticated": False})
    assert request("state", browser=True)[0] == 401
    assert request("logout", {}, browser=True)[0] == 200
