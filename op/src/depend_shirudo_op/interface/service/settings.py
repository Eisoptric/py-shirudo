"""Which model service the pipeline calls, and the Claude Code controls.

Set from the dashboard and kept in ``<data>/settings.json``, readable by
this user only. The API key goes in and never comes back out: the
dashboard is told whether one is set and its last four characters. The same
goes for the webhook, of which it is told the host.
"""

import json
import os
import re
import tempfile
import threading
import time

from depend_shirudo_op.application import promote
from depend_shirudo_op.infrastructure import models, webhook
from depend_shirudo_op.interface.service.util import load_json, read


class Settings:
    """Mixed into the operator: needs ``data``, ``args``, ``defaults``, ``log``."""

    BACKENDS = ("claude-code", "openai", "api")
    EFFORTS = ("low", "medium", "high", "xhigh", "max")

    def settings(self):
        saved = load_json(os.path.join(self.data, "settings.json"), {})
        endpoint = saved.get("endpoint") or self.defaults["endpoint"] or ""
        # A pre-preview key has no record of the destination it was entered for.
        bound = bool(endpoint) and saved.get("key_endpoint") == endpoint
        # Nothing saved: the default period. A saved choice is kept, and a timer
        # saved without its confirmation (an earlier build's, or "a person
        # promotes") waits for a person until the setting is saved again.
        promotion = saved.get("promote_after", self.defaults["promote_after"])
        if "promote_after" in saved and not saved.get("promotion_confirmed"):
            promotion = -1
        return {"backend": saved.get("backend") or self.defaults["backend"],
                "endpoint": endpoint,
                "model": saved.get("model") or self.defaults["model"],
                "api_key": (saved.get("api_key") or "") if bound else "",
                "claude_code_enabled": saved.get("claude_code_enabled", True),
                # How much the pipeline does at once, and per pass. 0 is no limit.
                "jobs": saved.get("jobs", self.defaults["jobs"]),
                "budget_calls": saved.get("budget_calls", self.defaults["budget_calls"]),
                # When the pipeline runs, and how long a upatch only observes.
                "every": saved.get("every", self.defaults["every"]),
                "promote_after": promotion,
                "promote_calls": saved.get("promote_calls", self.defaults["promote_calls"]),
                "promote_by": saved.get("promote_by", self.defaults["promote_by"]),
                "notify_url": saved.get("notify_url", self.defaults["notify_url"]),
                "effort": saved.get("effort") or self.defaults["effort"]}

    def _write_settings(self, values):
        values = dict(values, key_endpoint=values["endpoint"] if values["api_key"] else "",
                      promotion_confirmed=values["promote_after"] >= 0)
        path = os.path.join(self.data, "settings.json")
        descriptor, temp = tempfile.mkstemp(dir=self.data, prefix=".settings-")
        try:
            with os.fdopen(descriptor, "w") as file:
                json.dump(values, file)
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    def public_settings(self):
        saved = self.settings()
        key = saved.pop("api_key")
        notify = saved.pop("notify_url")
        return dict(saved, notify_host=webhook.host(notify) if notify else "", key_set=bool(key), key_hint=key[-4:] if len(key) >= 12 else "",
                    backends=list(self.BACKENDS), efforts=list(self.EFFORTS),
                    claude_code=self.claude_status())

    def save_settings(self, body):
        from depend_shirudo_op.infrastructure.models.openai_compat import check_endpoint

        if not isinstance(body, dict):
            raise ValueError("not an object")
        current = self.settings()
        backend = body.get("backend", current["backend"])
        if backend not in self.BACKENDS:
            raise ValueError("unknown backend")
        model = str(body.get("model", current["model"])).strip()
        if not model or len(model) > 120 or not re.match(r"^[\w.:/@-]+$", model):
            raise ValueError("the model name is empty or has characters a model name does not have")
        endpoint = str(body.get("endpoint", current["endpoint"]) or "").strip()
        if backend == "openai" or endpoint:
            try:
                endpoint = check_endpoint(endpoint)
            except Exception as error:
                raise ValueError(str(error)) from None
        key = current["api_key"] if endpoint == current["endpoint"] else ""
        if body.get("clear_key"):
            key = ""
        elif isinstance(body.get("api_key"), str) and body["api_key"].strip():
            key = body["api_key"].strip()
            if len(key) > 400 or re.search(r"\s", key):
                raise ValueError("that does not look like an API key")
        limits = {}
        for name, most in (("jobs", 256), ("budget_calls", 1_000_000)):
            value = body.get(name, current[name])
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= most:
                raise ValueError(f"{name} must be a whole number from 0 (no limit) to {most}")
            limits[name] = value
        # Seconds between passes; seconds in observe mode (-1: a person promotes), and calls.
        for name, least, most in (("every", 60, 7 * 86400), ("promote_after", -1, 30 * 86400),
                                  ("promote_calls", 1, 10_000_000)):
            value = body.get(name, current[name])
            if isinstance(value, bool) or not isinstance(value, int) or not least <= value <= most:
                raise ValueError(f"{name} must be a whole number from {least} to {most}")
            limits[name] = value
        limits["promote_by"] = body.get("promote_by", current["promote_by"])
        if limits["promote_by"] not in promote.BY:
            raise ValueError("a upatch enforces by calls, by time or by both")
        notify = current["notify_url"]
        if body.get("clear_notify"):
            notify = ""
        elif isinstance(body.get("notify_url"), str) and body["notify_url"].strip():
            notify = webhook.check(body["notify_url"].strip())
        effort = body.get("effort", current["effort"])
        if effort not in self.EFFORTS:
            raise ValueError("unknown effort")
        limits["effort"] = effort
        self._write_settings({"backend": backend, "endpoint": endpoint, "model": model,
                              "api_key": key, "notify_url": notify,
                              "claude_code_enabled": current["claude_code_enabled"], **limits})
        self.apply_settings()
        self.log(f"dashboard: settings saved ({backend}, {model}"
                 + (f", {endpoint}" if backend == "openai" else "")
                 + f"; {limits['jobs'] or 'all'} at once, "
                 + f"{limits['budget_calls'] or 'no limit of'} calls per pass)")

    def apply_settings(self):
        saved = self.settings()
        self.args.backend, self.args.model = saved["backend"], saved["model"]
        self.args.model_credentials = (saved["endpoint"], saved["api_key"])
        self.args.endpoint, self.args.api_key = self.args.model_credentials
        self.args.jobs, self.args.budget_calls = saved["jobs"], saved["budget_calls"]
        self.args.every, self.args.effort = saved["every"], saved["effort"]
        # -1 means never: a person promotes each upatch.
        self.args.promote_calls, self.args.promote_by = saved["promote_calls"], saved["promote_by"]
        self.args.notify_url = saved["notify_url"] or None
        self.args.promote_after = None if saved["promote_after"] < 0 else saved["promote_after"]

    def test_settings(self):
        from depend_shirudo_op.errors import ForgeError

        saved = self.settings()
        if self.paused():
            return False, self.paused()
        try:
            if saved["backend"] == "openai":
                from depend_shirudo_op.infrastructure.models.openai_compat import endpoint_key, ping

                key = endpoint_key(saved["endpoint"], saved["api_key"])
                return True, ping(saved["endpoint"], key, saved["model"])
            model = models.make(self.args)
            answer = model._call("You answer in JSON.", 'Answer {"ok": true}.', {
                "type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
                "additionalProperties": False})
            return True, f"{saved['model']} answered: {json.dumps(answer)}"
        except ForgeError as error:
            return False, f"{error.category}: {error}"
        except Exception as error:
            return False, f"{type(error).__name__}: {error}"

    def paused(self):
        """Why the pipeline should make no model calls right now, or None."""
        saved = self.settings()
        if saved["backend"] == "claude-code" and not saved["claude_code_enabled"]:
            return "Claude Code is disabled"
        return None

    def _claude_cli(self):
        from depend_shirudo_op.infrastructure.models.claude_code import find_cli

        try:
            return find_cli()
        except Exception:
            return None

    def claude_status(self, fresh=False):
        """Whether the claude CLI is there and signed in. Asked of the CLI at
        most every 20 seconds. Only what the dashboard needs: not the
        account's name, address or organisation."""
        import subprocess

        now = time.time()
        cached = getattr(self, "_claude", None)
        if cached and not fresh and now - cached[0] < 20:
            status = dict(cached[1])
        else:
            status = {"available": False, "logged_in": False, "method": None, "expires": None}
            cli_path = self._claude_cli()
            if cli_path:
                status["available"] = True
                try:
                    done = subprocess.run([cli_path, "auth", "status"], capture_output=True,
                                       text=True, timeout=15)
                    doc = json.loads(done.stdout)
                    status.update(logged_in=bool(doc.get("loggedIn")),
                                  method=doc.get("authMethod"), expires=doc.get("loginExpiresAt"))
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
            self._claude = (now, status)
        login = getattr(self, "_login", None)
        running = bool(login and login["process"].poll() is None)
        status.update(enabled=self.settings()["claude_code_enabled"], login_running=running,
                      login_url=login.get("url") if login and running else None)
        return status

    def claude_login(self):
        """Start the CLI's own sign-in. It opens the browser on this machine
        and the person signs in there; this service never sees a password or
        a token. If the CLI prints a URL instead, the dashboard shows it."""
        import subprocess

        cli_path = self._claude_cli()
        if not cli_path:
            return False, "the claude CLI was not found on the operator host"
        login = getattr(self, "_login", None)
        if login and login["process"].poll() is None:
            return True, "a sign-in is already in progress"
        log_path = os.path.join(self.data, "claude_login.log")
        out = os.fdopen(os.open(log_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w")
        process = subprocess.Popen([cli_path, "auth", "login"], stdin=subprocess.DEVNULL,
                                   stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        self._login = {"process": process, "url": None, "started": time.time()}

        def watch():
            deadline = time.time() + 600
            while process.poll() is None and time.time() < deadline:
                text = read(log_path, "") or ""
                found = re.search(r"https://[^\s\"'<>]+", text)
                if found:
                    self._login["url"] = found.group(0)
                time.sleep(1)
            if process.poll() is None:
                process.terminate()
            self._claude = None   # ask the CLI again
            self.log("dashboard: Claude Code sign-in " + (
                "finished" if process.returncode == 0 else "ended without signing in"))

        threading.Thread(target=watch, name="claude-login", daemon=True).start()
        self.log("dashboard: Claude Code sign-in started; continue in the browser")
        return True, "continue in the browser window that opened"

    def claude_enable(self, enabled):
        values = self.settings()
        values["claude_code_enabled"] = bool(enabled)
        self._write_settings(values)
        if not enabled and self.args.backend == "claude-code":
            # Stop the pass that is running, not only the next one.
            model = getattr(self.args, "current_model", None)
            if model is not None and hasattr(model, "exhausted"):
                model.exhausted = "Claude Code was disabled from the dashboard"
        self.log(f"dashboard: Claude Code {'enabled' if enabled else 'disabled'}")
        return True, "enabled" if enabled else "disabled"
