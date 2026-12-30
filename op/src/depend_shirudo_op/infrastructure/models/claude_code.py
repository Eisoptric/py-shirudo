"""The blue and red models through the Claude Code CLI (``claude -p``).

Same prompts and schemas as every backend (``base.py``); only the transport differs. The
CLI uses the account it is logged in with, so no API key is needed and
usage counts against that account's plan.

Each call is a fresh process in an empty directory, with no tools, no
settings and the forge's own system prompt, so nothing from a project
(CLAUDE.md, memory, files) reaches the model beyond the prompt itself.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import tempfile

from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.models.base import MODEL, Model

_APP_GLOB = os.path.expanduser(
    "~/Library/Application Support/Claude/claude-code/*/*/claude.app/Contents/MacOS/claude")


def find_cli():
    named = os.environ.get("DEPEND_SHIRUDO_CLAUDE_BIN")
    if named:
        # An explicit choice is not second-guessed: if it is wrong, say so.
        if not os.path.isfile(named):
            raise ForgeError(f"DEPEND_SHIRUDO_CLAUDE_BIN names {named}, which does not exist",
                             "missing_dependency")
        return named
    path = shutil.which("claude")
    if not path:
        found = sorted(glob.glob(_APP_GLOB))
        path = found[-1] if found else None
    if not path:
        raise ForgeError("the claude CLI was not found; set DEPEND_SHIRUDO_CLAUDE_BIN", "missing_dependency")
    return path


class ClaudeCodeModel(Model):
    def __init__(self, model=MODEL, effort="high", cli=None, timeout=1200):
        super().__init__(model=model, effort=effort)
        self.cli = cli or find_cli()
        self.timeout = timeout

    def _once(self, system, user, schema):
        env = {name: value for name, value in os.environ.items()
               if name not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}  # the account login, not a key
        cmd = [self.cli, "-p", "--system-prompt", system, "--tools", "", "--setting-sources", "",
               "--model", self.model, "--effort", self.effort_now(), "--output-format", "json",
               "--json-schema", json.dumps(schema)]
        with tempfile.TemporaryDirectory(prefix="depend-shirudo-cc-") as cwd:
            try:
                done = subprocess.run(cmd, input=user, capture_output=True, text=True,
                                   timeout=self.timeout, cwd=cwd, env=env)
            except subprocess.TimeoutExpired:
                raise ForgeError(f"the claude CLI ran longer than {self.timeout}s", "model_error") from None
        try:
            doc = json.loads(done.stdout)
        except ValueError:
            tail = (done.stderr or done.stdout).strip().splitlines()[-2:]
            raise ForgeError(f"the claude CLI gave no result: {' | '.join(tail)}", "model_error") from None

        usage = doc.get("usage") or {}
        self._count(sum(usage.get(name) or 0 for name in (
            "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")),
            usage.get("output_tokens"))
        if doc.get("is_error"):
            text = str(doc.get("result"))[:300]
            if re.search(r"limit|usage credits|quota", text, re.I):
                # The account's allowance is spent: the base class stops asking for this pass.
                raise ForgeError(f"the account's usage limit was reached: {text}", "model_quota")
            raise ForgeError(f"the claude CLI reported an error: {text}", "model_error")
        answer = doc.get("structured_output")
        if not isinstance(answer, dict):
            raise ForgeError("the model's answer was not the requested JSON "
                             f"({str(doc.get('result'))[:200]})", "model_error")
        return answer
