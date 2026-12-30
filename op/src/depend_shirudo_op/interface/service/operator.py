"""The operator: what it knows about its targets, and the pipeline it runs."""

import collections
import json
import os
import re
import secrets
import threading
import time

from depend_shirudo_spec import tree as tree_mod
from depend_shirudo_spec.errors import TrustError

from depend_shirudo_op.application import anomalies, notices, promote, publish, scan
from depend_shirudo_op.application.adapters import AdapterHub
from depend_shirudo_op.application.keyring import Keyring
from depend_shirudo_op.application.progress import Progress
from depend_shirudo_op.infrastructure import json_files
from depend_shirudo_op.interface.service.accounts import DashboardAccounts
from depend_shirudo_op.interface.service.ingest import LogIngest
from depend_shirudo_op.interface.service.settings import Settings
from depend_shirudo_op.interface.service.util import HOST, ID, load_json
from depend_shirudo_op.interface.service.views import Views


class Operator(Settings, Views):
    def __init__(self, data, args):
        self.data = os.path.abspath(data)
        self.args = args
        self.tree_dir = os.path.join(self.data, "tree")
        self.inventory_dir = os.path.join(self.data, "inventory")
        self.work = os.path.join(self.data, "scan")
        self.sources_dir = os.path.join(self.data, "sources")
        for directory in (self.tree_dir, self.inventory_dir, self.work, self.sources_dir):
            os.makedirs(directory, exist_ok=True)
        self.keyring = Keyring(self.data, args.root_key)
        self.signer_id = None
        if args.key:
            from depend_shirudo_op.infrastructure import signing
            self.signer_id = signing.fingerprint(signing.public_key(args.key))[:16]
        self.docker_url = self.docker_cert = None
        self.token = self._token("report_token")
        self.admin_token = self._token("admin_token")
        if self.admin_token == self.token:
            raise ValueError("the dashboard and reporting tokens must be different")
        self.adapters = AdapterHub(self.data)
        self.accounts = DashboardAccounts.configured(self.admin_token, getattr(args, "demo_login", False))
        self.ingest = LogIngest(self)
        self.defaults = {"backend": args.backend, "model": args.model,
                         "endpoint": getattr(args, "endpoint", None),
                         "jobs": args.jobs or 0, "budget_calls": args.budget_calls or 0,
                         "every": args.every, "effort": args.effort,
                         "promote_after": -1 if args.promote_after is None
                         else args.promote_after,
                         "promote_calls": args.promote_calls, "promote_by": args.promote_by,
                         "notify_url": args.notify_url or ""}
        self.apply_settings()
        args.paused_reason = self.paused
        self._backfill()
        self.log_lines = collections.deque(maxlen=400)
        self.events = collections.deque(maxlen=400)
        self._log_seen = collections.deque(maxlen=4000)   # events already taken from logs
        self.targets = {}          # "host-pid" -> what the last report said about the process
        self._seen = {}            # "host-pid" -> (started, highest event seq taken)
        self.scan = {"running": False, "pass_started": None, "last_finished": None,
                     "next_at": None, "passes": 0}
        self.progress = Progress()      # where each advisory of the running pass is
        # The audits a person asked for from the dashboard: one at a time each.
        self.audits = {"reach": {"running": False}, "neighbours": {"running": False}}
        self._told_not_copied = False
        self.wake = threading.Event()
        self.notice_wake = args.notice_wake = threading.Event()
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.started = time.time()

    def _token(self, name):
        path = os.path.join(self.data, name)
        if not os.path.exists(path):
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(secrets.token_urlsafe(32))
        with open(path, encoding="ascii") as f:
            os.fchmod(f.fileno(), 0o600)
            token = f.read().strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
            raise ValueError(f"invalid {name} file")
        return token

    def _backfill(self):
        """Advisories settled before the dashboard existed have no entry of
        their own: make one from what the scan kept about them."""
        path = os.path.join(self.work, "advisories.json")
        known = load_json(path, {})
        before = len(known)
        for source in ("triage_cache.json", "state.json"):
            for key in load_json(os.path.join(self.work, source), {}):
                match = re.fullmatch(r"(.+)\|(.+)==(.+)", key)
                if match and key not in known and match.group(1).startswith("GHSA-"):
                    known[key] = {"id": match.group(1), "aliases": [], "package": match.group(2),
                                  "version": match.group(3), "summary": "", "loaded": None}
        if len(known) != before:
            json_files.save(path, known)

    def log(self, line):
        stamp = time.strftime("%H:%M:%S")
        for part in str(line).split("\n"):
            self.log_lines.append({"ts": time.time(), "line": part})
            print(f"{stamp} {part}", flush=True)

    def take_report(self, doc):
        if not isinstance(doc, dict):
            raise ValueError("not a report")
        host, pid = doc.get("host"), doc.get("pid")
        if not (isinstance(host, str) and HOST.match(host) and isinstance(pid, int)
                and isinstance(doc.get("packages"), list)):
            raise ValueError("not a report")
        name = f"{host}-{pid}"
        kept = {field: doc.get(field) for field in ("schema", "python", "packages", "upatches",
                                                   "started")}
        kept["service"] = str(doc.get("service") or host)[:63]
        kept["source_sha256"] = self.take_source(doc.get("source"))
        tmp = os.path.join(self.inventory_dir, f".{name}.tmp")
        with open(tmp, "w", encoding="utf-8") as file:
            json.dump(kept, file)
        os.replace(tmp, os.path.join(self.inventory_dir, name + ".json"))
        with self.lock:
            started, last = self._seen.get(name, (None, 0))
            if started != doc.get("started"):
                last = 0   # the process restarted: its event numbers start over
            for event in doc.get("events") or []:
                if isinstance(event, dict) and isinstance(event.get("seq"), int) and event["seq"] > last:
                    last = event["seq"]
                    self.events.append(dict(event, host=doc.get("service") or host, pid=pid))
            self._seen[name] = (doc.get("started"), last)
            self.targets[name] = {
                "service": str(doc.get("service") or host)[:63],
                "version": str(doc.get("version") or "")[:63],
                "instance": name, "host": host, "pid": pid, "python": doc.get("python"),
                "started": doc.get("started"),
                "last_seen": time.time(),
                "packages_total": len(kept["packages"]),
                "packages_loaded": sum(1 for package in kept["packages"] if package.get("loaded")),
                "upatches": (kept["upatches"] or {}).get("loaded", []),
                "not_loaded": (kept["upatches"] or {}).get("not_loaded", []),
                "generation": (kept["upatches"] or {}).get("generation"),
                "source": kept["source_sha256"],
            }

    def take_source(self, source):
        """Keep the application source a process sent, under its digest.
        Returns the digest if the operator now holds that source, else None:
        a digest alone, for a source never received, is of no use."""
        if not isinstance(source, dict):
            return None
        sha = source.get("sha256")
        if not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
            return None
        path = os.path.join(self.sources_dir, sha + ".json")
        files = source.get("files")
        if isinstance(files, dict) and files and all(
                isinstance(name, str) and isinstance(text, str) for name, text in files.items()):
            if sum(len(text) for text in files.values()) > 400_000 or len(files) > 2000:
                return None
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as file:
                json.dump({"sha256": sha, "files": files,
                           "truncated": bool(source.get("truncated"))}, file)
            os.replace(tmp, path)
        return sha if os.path.isfile(path) else None

    def target_settings(self, address):
        """The environment a target needs to find this operator, as the text
        of an env file: where it is, what to report with, which key to trust."""
        import base64

        from depend_shirudo_spec.trust import MLDSAVerifier

        if not self.args.key:
            raise TrustError("target settings require a signing key")
        try:
            trusted = MLDSAVerifier.from_dir(os.path.join(self.data, "trusted"))
        except OSError as error:
            raise TrustError("cannot read the trusted public keys") from error
        pinned = self.keyring.pinned()
        if pinned not in trusted.keys.values():
            raise TrustError("the signing key is not trusted")
        # Export only the key in use, never a fallback to unsigned mode.
        key = base64.b64encode(pinned).decode("ascii")
        text = (f"DEPEND_SHIRUDO_OP_URL=http://{address}\n"
                f"DEPEND_SHIRUDO_REPORT_TOKEN={self.token}\n"
                f"DEPEND_SHIRUDO_KEYS={key}\n")
        if self.keyring.epoch():
            text += f"DEPEND_SHIRUDO_KEYS_EPOCH={self.keyring.epoch()}\n"
        if self.docker_url:
            text += (f"DEPEND_SHIRUDO_DOCKER_OP_URL={self.docker_url}\n"
                     f"DEPEND_SHIRUDO_DOCKER_CERT={self.docker_cert}\n")
        return text

    def write_target_settings(self, address):
        """Validate before atomically replacing the private environment file."""
        import tempfile

        text = self.target_settings(address)
        path = os.path.join(self.data, "target.env")
        with tempfile.NamedTemporaryFile("w", dir=self.data, delete=False) as file:
            file.write(text)
        os.replace(file.name, path)
        return path

    def start_over(self):
        """Forget everything the pipeline learned and published: advisories,
        verdicts, cases, the tree, what targets reported. The signing key,
        the settings and the report token stay. Refused while a pass runs."""
        import shutil

        if self.scan["running"]:
            return False, "a pass is running; wait for it to finish"
        with publish.TREE_LOCK:
            for directory in (self.work, self.tree_dir, self.inventory_dir, self.sources_dir):
                shutil.rmtree(directory, ignore_errors=True)
                os.makedirs(directory, exist_ok=True)
            self.keyring.export(self.tree_dir)
        with self.lock:
            self.targets.clear()
            self._seen.clear()
            self.events.clear()
        self.log("dashboard: started over. Everything learned and published was removed; "
                 "restart the targets so that they accept the new tree.")
        self.wake.set()
        return True, "removed; a new pass is starting"

    def stop_workers(self):
        """Wake sleepers without starting a new pass or sending queued notices."""
        with self.lock:
            self.stopping.set()
            self.wake.set()
            self.notice_wake.set()
        self.adapters.lab.close()

    def request_scan(self):
        """Coalesce concurrent clicks instead of scheduling a second pass."""
        with self.lock:
            if self.stopping.is_set() or self.args.no_scan:
                return False, "scan_disabled"
            if self.scan["running"] or self.wake.is_set():
                return False, "scan_busy"
            self.wake.set()
            return True, None

    def run_scans(self):
        while True:
            with self.lock:
                if self.stopping.is_set():
                    return
                self.wake.clear()
                self.scan.update(running=True, pass_started=time.time(), next_at=None)
            self.apply_settings()
            # With the model service switched off a pass still looks up advisories
            # (and promotions go on); it only makes no model calls.
            self.args.list = bool(self.paused())
            if self.args.list:
                self.log(f"{self.paused()}: this pass lists advisories and builds nothing")
            try:
                scan.run_pass(self.args, self.log, self.progress)
            except Exception as error:   # OSV down, a bad report file: the next pass tries again
                self.log(f"scan pass failed: {type(error).__name__}: {error}")
            self.progress.clear()
            with self.lock:
                self.scan.update(running=False, last_finished=time.time(),
                                 passes=self.scan["passes"] + 1,
                                 next_at=time.time() + self.args.every)
            self.wake.wait(self.args.every)

    # -- what a person asks for from the dashboard -----------------------------------

    def start_audit(self, kind):
        """Run an audit in the background. Returns ``(started, message)``."""
        from depend_shirudo_op.application import audit
        from depend_shirudo_op.infrastructure import models, sandbox

        if kind not in self.audits:
            return False, "no such audit"
        if self.audits[kind].get("running"):
            return False, "it is already running"
        if kind == "reach" and self.paused():
            return False, self.paused()
        self.audits[kind] = {"running": True, "started": time.time()}

        def run():
            try:
                if kind == "reach":
                    result = audit.source_triage_report(self.args, models.make(self.args))
                else:
                    result = audit.neighbour_check(self.args, sandbox.make(self.args))
            except Exception as error:
                result = {"error": f"{type(error).__name__}: {error}"[:300]}
            self.audits[kind] = {"running": False, "started": self.audits[kind]["started"],
                                 "finished": time.time(), "result": result}
            self.log(f"dashboard: the {kind} audit finished"
                     + (f": {result['error']}" if result.get("error") else ""))

        threading.Thread(target=run, name=f"audit-{kind}", daemon=True).start()
        self.log(f"dashboard: the {kind} audit started")
        return True, "started"

    def replace_key(self, address):
        """A new signing key takes over and the old one is refused from then on."""
        from depend_shirudo_op.infrastructure import signing

        if not self.args.key:
            return 409, "there is no signing key"
        try:
            epoch = self.keyring.replace(self.tree_dir)
        except TrustError as error:
            return 409, str(error)
        self.signer_id = signing.fingerprint(signing.public_key(self.args.key))[:16]
        self.write_target_settings(address)
        self.log(f"dashboard: the signing key was replaced; key list {epoch}, signer {self.signer_id}")
        notices.add(self.args, "key", f"The signing key was replaced (key list {epoch}, signer "
                    f"{self.signer_id}). The key before it is refused by every process that has read "
                    "the new list.", epoch=epoch, signer=self.signer_id)
        return 200, f"key list {epoch}, signer {self.signer_id}"

    def test_notice(self):
        """Send one notice now, so that a person sees whether it arrives."""
        from depend_shirudo_op.infrastructure import webhook

        if not self.args.notify_url:
            return False, "no webhook is set"
        error = webhook.post(self.args.notify_url, {
            "source": "depend-shirudo", "id": 0, "at": time.time(), "event": "test",
            "text": "This is a test from the depend-shirudo operator.",
            "upatch": None, "target": None, "fixes": [], "facts": {}})
        return error is None, error or "delivered"

    def add_upatch(self, body):
        """Publish a upatch a person wrote, in observe mode unless told
        otherwise. Returns ``(status, message)``. The gate checks its source
        exactly as it checks a model's."""
        from depend_shirudo_spec.errors import UpatchError

        if not isinstance(body, dict):
            return 400, "not an object"
        upatch_id = str(body.get("id") or "").strip()
        target = str(body.get("target") or "").strip()
        source = body.get("source")
        if not ID.match(upatch_id):
            return 400, "the id must be lower-case letters, digits, dots and dashes"
        if not re.fullmatch(r"[\w.]+:[\w.]+", target):
            return 400, "the target must be module:qualname"
        if not isinstance(source, str) or not source.strip():
            return 400, "there is no source"
        mode = body.get("mode") or "observe"
        if mode not in ("observe", "enforce"):
            return 400, "the mode is observe or enforce"
        fixes = [str(fix).strip() for fix in body.get("fixes") or [] if str(fix).strip()]
        selector = {}
        if str(body.get("package") or "").strip():
            selector["dist"] = str(body["package"]).strip()
        if str(body.get("specifier") or "").strip():
            selector["specifier"] = str(body["specifier"]).strip()
        try:
            with publish.TREE_LOCK:
                tree = publish.add(self.tree_dir, upatch_id, target, source.encode(), fixes=fixes,
                                   selector=selector, mode=mode, key=self.args.key)
        except (UpatchError, ValueError) as error:
            return 400, str(error)
        self.log(f"dashboard: {upatch_id} was published by hand on {target}, {mode} mode, "
                 f"generation {tree.generation}")
        return 200, f"published in {mode} mode, generation {tree.generation}"

    def take_event(self, record):
        """One engine event that arrived as a log line. Logs get replayed, so
        the same event is taken once."""
        key = (record.get("instance"), record.get("ts"), record.get("event"), record.get("id"))
        with self.lock:
            if key in self._log_seen:
                return
            self._log_seen.append(key)
            self.events.append(dict(record, host=record.get("service") or record.get("host")))

    def touch(self, instance):
        """A sign of life from a process whose last report still stands."""
        with self.lock:
            target = self.targets.get(instance)
            if target:
                target["last_seen"] = time.time()
        path = os.path.join(self.inventory_dir, os.path.basename(instance) + ".json")
        if os.path.exists(path):
            os.utime(path)

    def prune(self, older_than=900):
        """Forget processes that stopped reporting: copies of a microservice
        come and go, and a dead one must not keep its packages on the list."""
        now = time.time()
        for name in os.listdir(self.inventory_dir):
            path = os.path.join(self.inventory_dir, name)
            if name.endswith(".json") and now - os.path.getmtime(path) > older_than:
                os.remove(path)
                with self.lock:
                    self.targets.pop(name[:-5], None)

    def run_promotions(self):
        while not self.stopping.wait(20):
            try:
                self.prune()
                self.adapters.advance()
            except OSError:
                pass
            try:
                promote.promote_soaked(self.args, self.log, quiet=True)
            except Exception as error:
                self.log(f"promotion check failed: {type(error).__name__}: {error}")
            try:
                anomalies.check(self.args, self.log)
                publish.copy_again()
                self._tell_not_copied()
            except Exception as error:
                self.log(f"check of the enforcing upatches failed: {type(error).__name__}: {error}")

    def _tell_not_copied(self):
        """One notice each time copying the tree starts to fail."""
        failed = self.tree_dir in publish.NOT_COPIED
        if failed and not self._told_not_copied:
            notices.add(self.args, "copy", "The published tree could not be copied to where targets "
                        "read it. They keep what they have, also a upatch that was withdrawn here. "
                        "It is tried again.")
        self._told_not_copied = failed

    def run_notices(self):
        while True:
            self.notice_wake.wait(15)
            self.notice_wake.clear()
            if self.stopping.is_set():
                return
            try:
                notices.deliver(self.args, self.log)
            except Exception as error:
                self.log(f"sending notices failed: {type(error).__name__}: {error}")

    def act(self, upatch_id, action, generation=None):
        with publish.TREE_LOCK:
            tree = publish.load_tree(self.tree_dir, None)
            if generation is not None and generation != tree.generation:
                return 409, "stale_tree"
            upatch = tree.desired().get(upatch_id)
            if upatch is None:
                return 404, f"'{upatch_id}' is not in the tree"
            if action == "promote":
                if upatch.mode == "enforce":
                    return 409, "it already enforces"
                publish.enforce(tree, upatch)
                anomalies.enforced(self.args, upatch)
            elif action == "resume":
                if not promote.resume(self.args, upatch):
                    return 409, "it is not held"
                self.log(f"dashboard: resume {upatch_id}: the calls so far are set aside, "
                         "it is observed from the start")
                return 200, "observed from the start"
            else:
                tree.operations.append(tree_mod.Operation(
                    seq=len(tree.operations) + 1, op="delete", id=upatch_id))
            tree = publish.publish(self.tree_dir, tree, self.args.key)
        self.log(f"dashboard: {action} {upatch_id}  generation {tree.generation}")
        if self.tree_dir in publish.NOT_COPIED:
            return 200, (f"generation {tree.generation}, but copying it to where targets read it "
                         "failed: they do not have it yet; trying again")
        return 200, f"generation {tree.generation}"
