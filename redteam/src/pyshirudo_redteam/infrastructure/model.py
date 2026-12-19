"""The model service: one question, one JSON answer.

Two ways to reach one:

    claude-code   the Claude Code CLI, with the account it is logged in to
    openai        any OpenAI-compatible HTTP endpoint (PYSHIRUDO_API_KEY)

Each Claude Code call is a fresh process in an empty directory, with no
tools and no settings, so nothing from a project reaches the model except
the prompt.
"""

import glob
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

DEFAULT_MODEL = "claude-opus-5-5"
_APP_GLOB = os.path.expanduser(
    "~/Library/Application Support/Claude/claude-code/*/*/claude.app/Contents/MacOS/claude")


class ModelError(Exception):
    pass


class Model:
    """Shared by both backends: counting, and trying again after a failure."""

    retries = 2

    def __init__(self, name, effort):
        self.name = name
        self.effort = effort
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self._lock = threading.Lock()

    def ask(self, system, user, schema, effort=None):
        """The model's answer to ``user`` as a dictionary that fits ``schema``.
        ``effort`` overrides the setting for this one call: reading and
        judging need less thought than writing, and thought is paid for."""
        last_error = None
        for attempt in range(self.retries + 1):
            try:
                return self._ask_once(system, user, schema, effort or self.effort)
            except ModelError as error:
                last_error = error
                time.sleep(5 * (attempt + 1))
        raise last_error

    def _count(self, input_tokens, output_tokens):
        with self._lock:
            self.calls += 1
            self.input_tokens += input_tokens or 0
            self.output_tokens += output_tokens or 0

    def _ask_once(self, system, user, schema, effort):
        raise NotImplementedError


def find_claude():
    named = os.environ.get("PYSHIRUDO_CLAUDE_BIN")
    if named:
        if not os.path.isfile(named):
            raise ModelError(f"PYSHIRUDO_CLAUDE_BIN names {named}, which does not exist")
        return named
    on_path = shutil.which("claude")
    if on_path:
        return on_path
    installed = sorted(glob.glob(_APP_GLOB))
    if installed:
        return installed[-1]
    raise ModelError("the claude CLI was not found; set PYSHIRUDO_CLAUDE_BIN")


class ClaudeCode(Model):
    def __init__(self, name=DEFAULT_MODEL, effort="medium", timeout=1200):
        super().__init__(name, effort)
        self.cli = find_claude()
        self.timeout = timeout

    def _ask_once(self, system, user, schema, effort):
        # The account's login is used, never a key from the environment.
        environment = dict(os.environ)
        environment.pop("ANTHROPIC_API_KEY", None)
        environment.pop("ANTHROPIC_AUTH_TOKEN", None)
        command = [self.cli, "-p", "--system-prompt", system, "--tools", "",
                   "--setting-sources", "", "--model", self.name, "--effort", effort,
                   "--output-format", "json", "--json-schema", json.dumps(schema)]
        with tempfile.TemporaryDirectory(prefix="redteam-model-") as empty_directory:
            try:
                done = subprocess.run(command, input=user, capture_output=True, text=True,
                                      timeout=self.timeout, cwd=empty_directory, env=environment)
            except subprocess.TimeoutExpired:
                raise ModelError(f"the claude CLI ran longer than {self.timeout}s") from None
        try:
            document = json.loads(done.stdout)
        except ValueError:
            last_lines = (done.stderr or done.stdout).strip().splitlines()[-2:]
            raise ModelError("the claude CLI gave no result: " + " | ".join(last_lines)) from None
        usage = document.get("usage") or {}
        input_tokens = 0
        for field in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"):
            input_tokens += usage.get(field) or 0
        self._count(input_tokens, usage.get("output_tokens"))
        if document.get("is_error"):
            raise ModelError("the claude CLI reported an error: " + str(document.get("result"))[:300])
        answer = document.get("structured_output")
        if not isinstance(answer, dict):
            raise ModelError("the model's answer was not the requested JSON")
        return answer


class OpenAICompatible(Model):
    def __init__(self, endpoint, key, name, effort="medium", timeout=600):
        super().__init__(name, effort)
        self.url = endpoint.rstrip("/") + "/chat/completions"
        self.key = key
        self.timeout = timeout

    def _ask_once(self, system, user, schema, effort):
        instructions = (system + "\n\nAnswer with one JSON object and nothing else. It must fit "
                        "this JSON schema:\n" + json.dumps(schema))
        body = {"model": self.name, "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": instructions},
                             {"role": "user", "content": user}]}
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = "Bearer " + self.key
        request = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                document = json.load(response)
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise ModelError(f"the model endpoint failed: {getattr(error, 'reason', error)}") from None
        usage = document.get("usage") or {}
        self._count(usage.get("prompt_tokens"), usage.get("completion_tokens"))
        try:
            answer = json.loads(document["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError, ValueError):
            raise ModelError("the model's answer was not JSON") from None
        if not isinstance(answer, dict):
            raise ModelError("the model's answer was not a JSON object")
        return answer


def make_model(backend, name=DEFAULT_MODEL, effort="medium", endpoint=None):
    if backend == "openai":
        key = os.environ.get("PYSHIRUDO_API_KEY") or os.environ.get("OPENAI_API_KEY")
        return OpenAICompatible(endpoint or "https://api.openai.com/v1", key, name, effort)
    return ClaudeCode(name, effort)
