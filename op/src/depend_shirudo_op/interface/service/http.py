"""The operator service's HTTP side, and the command that starts it all.

One long-running process on the operator host.

It does three jobs:

  for targets      serves the signed tree and its payloads, and takes their
                   reports (what they run, what they refused)
  the pipeline     runs the scan pass on an interval and promotes upatches
                   whose observation period is over
  for people       a JSON API and the dashboard's files

    GET  /tree/tree.json  /tree/tree.json.sig
         /tree/blobs/<sha256>.py                         targets pull these: the
                                                         tree directory, as files
    POST /v1/reports                                     targets push these,
    POST /v1/logs                                        or a log collector does
         /tree/keys.json  /tree/keys.json.sig
    POST /api/login   POST /api/logout
    GET  /api/state   GET /api/case/<id>
    GET  /api/replica/<instance>                         the dashboard reads
    POST /api/upatches/<id>/promote | withdraw | resume  the dashboard acts
    POST /api/scan/run

Targets are not trusted with anything here: a report is data, checked for
shape and size, and a target can only read what is published. What a
target loads is decided by the signature on the tree, not by this service.
"""

import json
import mimetypes
import os
import re
import secrets
import threading
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs

from depend_shirudo_spec.adapter import MAX_ENVELOPE_BYTES
from depend_shirudo_spec.errors import TrustError, UpatchError
from depend_shirudo_op.application import publish
from depend_shirudo_op.application.keyring import Keyring
from depend_shirudo_op.interface.service import desktop
from depend_shirudo_op.interface.service.accounts import LoginBusy, guest_view, guest_replica
from depend_shirudo_op.interface.service.operator import Operator
from depend_shirudo_op.interface.service.util import HEX64, read

MAX_REPORT = 2 << 20
BROWSER_PATH = "/api/dashboard/"
STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


def handler(operator, *, targets_only=False):
    class Handler(BaseHTTPRequestHandler):
        server_version = "depend-shirudo-op"

        def log_message(self, *args):   # the operator's own log is enough
            pass

        def _send(self, status, body, content_type="application/json", *, cookie=None):
            if not isinstance(body, bytes):
                body = json.dumps(body, default=str).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if cookie is not None:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; "
                             "base-uri 'none'; object-src 'none'; form-action 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _file(self, path, content_type):
            data = read(path, binary=True)
            if data is None:
                return self._send(404, {"error": "not found"})
            self._send(200, data, content_type)

        def _authorized(self, token):
            supplied = self.headers.get("Authorization", "")
            return supplied.isascii() and secrets.compare_digest(supplied, "Bearer " + token)

        def _local_dashboard(self):
            host = self.headers.get("Host", "")
            port = self.server.server_port
            if host not in {f"127.0.0.1:{port}", f"localhost:{port}"}:
                return False
            origin = self.headers.get("Origin")
            return not origin or origin == "http://" + host

        def _dashboard_path(self):
            # Browser sessions live under a separate prefix. Target reports,
            # public assets and the original bearer API never use this cookie.
            path = self.path.partition("?")[0]
            self._browser = not targets_only and path.startswith(BROWSER_PATH)
            if self._browser:
                return "/api/" + path[len(BROWSER_PATH):]
            return path

        def _cookie_name(self):
            return "dep_shirudo_" + str(self.server.server_port)

        def _cookie(self, value):
            age = operator.accounts.TTL if value else 0
            return (f"{self._cookie_name()}={value}; Path={BROWSER_PATH}; "
                    f"Max-Age={age}; HttpOnly; SameSite=Strict")

        def _session(self):
            if self._browser:
                cookies = SimpleCookie()
                try:
                    cookies.load(self.headers.get("Cookie", ""))
                except CookieError:
                    return ""
                item = cookies.get(self._cookie_name())
                return item.value if item else ""
            header = self.headers.get("Authorization", "")
            return header[7:] if header.startswith("Bearer ") and header.isascii() else ""

        def _role(self):
            if not self._local_dashboard():
                return None
            if not self._browser and self._authorized(operator.admin_token):
                return "admin"  # Local, pre-existing management clients.
            return operator.accounts.role(self._session())

        def _login(self):
            raw = self._body(4096)
            if raw is None:
                return self._send(413, {"ok": False})
            try:
                body = json.loads(raw)
                if not isinstance(body, dict) or set(body) != {"username", "password"}:
                    raise ValueError()
                token = operator.accounts.login(body["username"], body["password"])
            except LoginBusy:
                return self._send(429, {"ok": False})
            except (TypeError, ValueError, RecursionError):
                return self._send(400, {"ok": False})
            if not token:
                return self._send(401, {"ok": False})
            if self._browser:
                operator.accounts.logout(self._session())
                return self._send(200, {"ok": True}, cookie=self._cookie(token))
            return self._send(200, {"ok": True, "session": token})

        def do_GET(self):
            path = self._dashboard_path()
            feed = re.fullmatch(r"/v2/feeds/([a-z0-9.-]{1,64})/manifest", path)
            if feed:
                service = feed[1]
                if not operator.adapters.authorized(service, self.headers.get("Authorization", "")):
                    return self._send(401, {"error": "not enrolled"})
                try:
                    raw = operator.adapters.read(service)
                except (ValueError, OSError, UpatchError):
                    return self._send(503, {"error": "feed unavailable"})
                if raw is None:
                    return self._send(404, {"error": "no publication"})
                return self._send(200, raw)
            if targets_only and not path.startswith("/tree/"):
                return self._send(404, {"error": "not found"})
            # The tree directory, served as the files it is. The same layout can be
            # copied to any web server or object store and read from there instead.
            if path == "/tree/tree.json":
                return self._file(os.path.join(operator.tree_dir, "tree.json"), "application/json")
            if path == "/tree/tree.json.sig":
                return self._file(os.path.join(operator.tree_dir, "tree.json.sig"),
                                  "application/octet-stream")
            if path in ("/tree/keys.json", "/tree/keys.json.sig"):
                return self._file(os.path.join(operator.tree_dir, path[len("/tree/"):]),
                                  "application/octet-stream")
            if path.startswith("/tree/blobs/"):
                name = path[len("/tree/blobs/"):]
                if not (name.endswith(".py") and HEX64.match(name[:-3])):
                    return self._send(400, {"error": "bad digest"})
                return self._file(os.path.join(operator.tree_dir, "blobs", name), "text/plain")
            if self._browser and (not self._local_dashboard()
                                  or self.headers.get("X-Depend-Shirudo") != "dashboard"):
                return self._send(403, {"error": "local dashboard required"})
            if self._browser and path == "/api/session":
                return self._send(200, {"authenticated": self._role() is not None})
            if path.startswith("/api/"):
                role = self._role()
                if not role:
                    return self._send(401, {"error": "login required"})
                if role == "guest" and path != "/api/state" and not path.startswith("/api/replica/"):
                    return self._send(403, {"error": "admin required"})
            if path == "/api/state":
                query = parse_qs(self.path.partition("?")[2], keep_blank_values=True)
                state = operator.state(replica=query.get("replica", [None])[0])
                if role == "guest":
                    state = guest_view(state)
                return self._send(200, dict(state, viewer={"role": role}))
            if path.startswith("/api/replica/"):
                found = operator.replica(path[len("/api/replica/"):])
                if role == "guest":
                    found = guest_replica(found)
                return self._send(200 if found else 404, found or {"error": "no such replica"})
            if path.startswith("/api/case/"):
                found = operator.case(path[len("/api/case/"):])
                return self._send(200 if found else 404, found or {"error": "no such case"})
            if path.startswith(("/api/", "/v1/", "/v2/", "/tree/")):
                return self._send(404, {"error": "not found"})
            # the dashboard's files; any other path is a page of the single-page app
            rel = os.path.normpath(path.lstrip("/"))
            full = os.path.join(STATIC, rel)
            if rel.startswith("..") or not os.path.isfile(full):
                full = os.path.join(STATIC, "index.html")
            if not os.path.isfile(full):
                return self._send(200, b"<h1>depend-shirudo</h1><p>The dashboard is not built. "
                                       b"Run <code>npm run build</code> in dashboard/.</p>",
                                  "text/html")
            self._file(full, mimetypes.guess_type(full)[0] or "application/octet-stream")

        def _body(self, cap):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None
            if not 0 <= length <= cap:
                return None
            return self.rfile.read(length)

        def do_POST(self):
            path = self._dashboard_path()
            if path == "/v2/reports":
                raw = self._body(MAX_REPORT)
                if raw is None:
                    return self._send(413, {"error": "too large"})
                service = self.headers.get("X-Depend-Service", "")
                if not operator.adapters.authorized(service, self.headers.get("Authorization", "")):
                    return self._send(401, {"error": "not enrolled"})
                try:
                    operator.adapters.accept(service, json.loads(raw))
                except (ValueError, TypeError, RecursionError, UpatchError):
                    return self._send(400, {"error": "invalid report or revision"})
                except OSError:
                    return self._send(503, {"error": "report store unavailable"})
                return self._send(200, {"ok": True})
            if targets_only and path not in ("/v1/reports", "/v1/logs"):
                # Read a small unread body first: closing with it unread makes Linux reset
                # the connection and drop the 404.
                self._body(64 * 1024)
                return self._send(404, {"error": "not found"})
            if path == "/v1/reports":
                if not self._authorized(operator.token):
                    return self._send(401, {"error": "bad token"})
                body = self._body(MAX_REPORT)
                if body is None:
                    return self._send(413, {"error": "too large"})
                try:
                    operator.take_report(json.loads(body))
                except (TypeError, ValueError):
                    return self._send(400, {"error": "not a report"})
                return self._send(200, {"ok": True})
            if path == "/v1/logs":
                if not self._authorized(operator.token):
                    return self._send(401, {"error": "bad token"})
                body = self._body(4 << 20)
                if body is None:
                    return self._send(413, {"error": "too large"})
                taken = sum(operator.ingest.feed(line)
                            for line in body.decode("utf-8", "replace").splitlines())
                return self._send(200, {"ok": True, "taken": taken})
            # Everything below changes state. A browser page on another site cannot
            # send this header without a preflight, which is never answered.
            if self.headers.get("X-Depend-Shirudo") != "dashboard":
                return self._send(403, {"error": "dashboard requests only"})
            if not self._local_dashboard():
                return self._send(403, {"error": "local dashboard required"})
            if path == "/api/login":
                return self._login()
            role = self._role()
            if path == "/api/logout" and (role or self._browser):
                self._body(4096)
                operator.accounts.logout(self._session())
                return self._send(200, {"ok": True}, cookie=self._cookie("") if self._browser else None)
            if not role:
                return self._send(401, {"error": "login required"})
            if role != "admin":
                self._body(300_000)
                return self._send(403, {"error": "admin required"})
            feed = re.fullmatch(r"/api/adapters/feeds/([a-z0-9.-]{1,64})", path)
            if feed:
                envelope = self._body(MAX_ENVELOPE_BYTES)
                if envelope is None:
                    return self._send(413, {"ok": False, "message": "oversized envelope"})
                try:
                    state = operator.adapters.publish(feed[1], envelope)
                except (OSError, ValueError, UpatchError, RecursionError):
                    return self._send(400, {"ok": False, "message": "invalid enrollment or update"})
                return self._send(202 if state == "pending" else 200, {"ok": True, "state": state})
            raw = self._body(300_000 if path == "/api/upatches" else 8192)
            if raw is None:
                return self._send(413, {"ok": False, "message": "invalid request length"})
            if path == "/api/adapters/rehearse":
                if raw.strip() not in (b"", b"{}"):
                    return self._send(400, {"ok": False, "message": "no parameters accepted"})
                status, answer = operator.adapters.lab.start()
                return self._send(status, answer)
            if path == "/api/upatches":
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    return self._send(400, {"ok": False, "message": "not JSON"})
                status, message = operator.add_upatch(body)
                return self._send(status, {"ok": status == 200, "message": message})
            match = re.fullmatch(r"/api/audits/(reach|neighbours)/run", path)
            if match:
                started, message = operator.start_audit(match.group(1))
                return self._send(200 if started else 409, {"ok": started, "message": message})
            if path == "/api/settings":
                try:
                    operator.save_settings(json.loads(raw or b"{}"))
                except (TypeError, ValueError) as error:
                    return self._send(400, {"ok": False, "message": str(error)})
                return self._send(200, {"ok": True, "settings": operator.public_settings()})
            if path == "/api/settings/test":
                worked, message = operator.test_settings()
                return self._send(200, {"ok": worked, "message": message})
            if path == "/api/notices/test":
                worked, message = operator.test_notice()
                return self._send(200, {"ok": worked, "message": message})
            if path == "/api/keys/replace":
                status, message = operator.replace_key(f"127.0.0.1:{self.server.server_port}")
                return self._send(status, {"ok": status == 200, "message": message})
            match = re.fullmatch(r"/api/claude/(login|enable|disable)", path)
            if match:
                worked, message = (operator.claude_login() if match.group(1) == "login"
                               else operator.claude_enable(match.group(1) == "enable"))
                return self._send(200, {"ok": worked, "message": message,
                                        "claude_code": operator.claude_status()})
            if path == "/api/target-settings":
                # What a target needs in its environment. It holds the report
                # token, so it is given to the dashboard only.
                try:
                    text = operator.target_settings(f"127.0.0.1:{self.server.server_port}")
                except (TrustError, OSError):
                    return self._send(503, {"ok": False, "message": "check signing and trusted keys"})
                return self._send(200, {"ok": True, "text": text})
            if path == "/api/start-over":
                worked, message = operator.start_over()
                return self._send(200 if worked else 409, {"ok": worked, "message": message})
            if path == "/api/scan/run":
                accepted, reason = operator.request_scan()
                return self._send(202 if accepted else 409, {"ok": accepted, "reason": reason})
            match = re.fullmatch(r"/api/upatches/([a-z0-9._-]{1,64})/(promote|withdraw|resume)", path)
            if match:
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    return self._send(400, {"ok": False, "message": "not JSON"})
                if not isinstance(body, dict) or ("generation" in body and type(body["generation"]) is not int):
                    return self._send(400, {"ok": False, "message": "invalid generation"})
                status, message = operator.act(match.group(1), match.group(2), body.get("generation"))
                if status == 409 and message == "stale_tree":
                    return self._send(status, {"ok": False, "reason": message})
                return self._send(status, {"ok": status == 200, "message": message})
            self._send(404, {"error": "not found"})

    return Handler


def configure(args):
    """Fill in what the scan pass expects from the one --data directory."""
    data = os.path.abspath(args.data)
    os.makedirs(data, mode=0o700, exist_ok=True)
    args.inventory = [os.path.join(data, "inventory")]
    args.sources = os.path.join(data, "sources")
    args.work = os.path.join(data, "scan")
    args.tree = os.path.join(data, "tree")
    args.list = args.triage_only = args.no_sandbox = False
    args.only = args.retry = None
    args.key = getattr(args, "key", None)
    return data


def start(args):
    """Everything up to the point of serving: the key, the lock, the operator,
    its threads and the listening socket. Returns ``(operator, server)``."""
    import fcntl

    from depend_shirudo_op.infrastructure import signing

    host, _, port = args.listen.rpartition(":")
    if host not in ("127.0.0.1", "localhost") or not port.isdigit() or int(port) > 65535:
        raise SystemExit("operator must listen on 127.0.0.1:<port> or localhost:<port>")
    if args.unsigned:
        raise SystemExit("the operator requires signed trees")
    data = configure(args)
    # One operator per data directory.
    lock = open(os.path.join(data, "operator.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise SystemExit(f"error: another operator is already running on {data}")

    try:
        keyring = Keyring(data, args.root_key)
        key = keyring.key
        trusted = os.path.join(data, "trusted")
        tree_path = os.path.join(args.tree, "tree.json")
        if not os.path.exists(key):
            if os.path.exists(tree_path) or os.path.exists(trusted):
                raise TrustError("missing signing key in an existing installation")
            keyring.create()
        args.key = key
        if os.path.isdir(trusted):
            keyring.settle(args.tree)       # also finishes a replacement that was cut short
        operator = Operator(data, args)
        operator.lock_file = lock
        if os.path.exists(tree_path):
            # A restart must never turn an unverified tree into a signed one.
            from depend_shirudo_spec.trust import MLDSAVerifier
            verifier = MLDSAVerifier([signing.public_key(key)])
            with open(tree_path, "rb") as tree:
                verifier.verify(tree.read(), read(tree_path + ".sig", binary=True))
        docker_port = desktop.port_for(args)
        server = desktop.OperatorServer(("127.0.0.1", int(port)), handler(operator))
        try:
            if docker_port is not None:
                server.start_targets(operator, docker_port, handler(operator, targets_only=True))
            operator.write_target_settings(f"127.0.0.1:{server.server_port}")
        except Exception:
            server.server_close()
            raise
    except Exception:
        lock.close()
        raise
    workers = []
    hook = None

    def close():
        operator.stop_workers()
        for worker in workers:
            worker.join()
        if hook is not None:
            with publish.TREE_LOCK:
                publish.AFTER_PUBLISH.remove(hook)
                publish.NOT_COPIED.discard(args.tree)
        lock.close()

    server.on_close = close
    try:
        if getattr(args, "publish_cmd", None):
            hook = publish.command_hook(args.publish_cmd, operator.log)
            publish.AFTER_PUBLISH.append(hook)
            if os.path.exists(tree_path):
                publish.NOT_COPIED.add(args.tree)
        operator.log(f"operator on http://127.0.0.1:{server.server_port}  data {data}  pid {os.getpid()}")
        jobs = [("promote", operator.run_promotions), ("notices", operator.run_notices)]
        if not args.no_scan:
            jobs.append(("scan", operator.run_scans))
        for name, target in jobs:
            worker = threading.Thread(target=target, name=name, daemon=True)
            worker.start()
            workers.append(worker)
    except Exception:
        server.server_close()
        raise
    return operator, server


def serve(args):
    import signal

    operator, server = start(args)

    def stop(signum, frame):
        operator.log("operator stopped")
        os._exit(0)   # builds run in threads; stopping means stopping now

    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        stop(None, None)
    return 0
