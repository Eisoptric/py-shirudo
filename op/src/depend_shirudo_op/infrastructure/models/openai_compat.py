"""The blue and red models through any OpenAI-compatible chat completions API.

Same prompts and schemas as every backend (``base.py``); only the transport differs.
"OpenAI-compatible" covers many servers that agree on the request shape and
differ on the details, so this asks for the strictest thing first and falls
back:

    1. response_format json_schema (structured output)
    2. response_format json_object, with the schema written into the prompt
    3. no response_format, with the schema written into the prompt

The step that worked is remembered for the rest of the object's life. The
answer is parsed and checked against the schema's required keys either way.

Standard library only: nothing to install, and nothing but the endpoint
the operator typed in receives the key.
"""

import json
import re
import urllib.error
import urllib.request

from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.models.base import Model

DEFAULT_ENDPOINT = "https://api.openai.com/v1"
_FORMATS = ("json_schema", "json_object", "none")


def check_endpoint(url):
    from depend_shirudo_spec.transport import endpoint

    try:
        return endpoint(url)
    except ValueError as exc:
        raise ForgeError(str(exc), "model_config") from None


def endpoint_key(url, key):
    # A generic environment variable has no consent to send to a custom host.
    import os

    if key or check_endpoint(url) != DEFAULT_ENDPOINT:
        return key or ""
    return os.environ.get("DEPEND_SHIRUDO_API_KEY") or os.environ.get("OPENAI_API_KEY") or ""


class OpenAICompatModel(Model):
    def __init__(self, endpoint, api_key, model, effort=None, timeout=600):
        super().__init__(model=model, effort=effort)
        self.endpoint = check_endpoint(endpoint)
        self.api_key = api_key or ""
        self.timeout = timeout
        self.format = 0          # index into _FORMATS: what this server accepts

    def _post(self, body):
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        request = urllib.request.Request(self.endpoint + "/chat/completions",
                                         data=json.dumps(body).encode(), headers=headers,
                                         method="POST")
        try:
            from depend_shirudo_spec.transport import send

            with send(request, timeout=self.timeout) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as e:
            text = e.read(2000).decode("utf-8", "replace")
            try:
                error = json.loads(text).get("error") or {}
                message = error.get("message") if isinstance(error, dict) else str(error)
                code = (error.get("code") or error.get("type") or "") if isinstance(error, dict) else ""
            except ValueError:
                message, code = text[:300], ""
            message = str(message or text)
            if self.api_key:
                message = message.replace(self.api_key, "[redacted]")
            message = message[:300]
            if e.code in (401, 403):
                raise ForgeError(f"the endpoint rejected the API key: {message}", "model_auth") from None
            if e.code == 429 and re.search(r"quota|billing|credit|insufficient", f"{code} {message}", re.I):
                raise ForgeError(f"the account's quota is used up: {message}", "model_quota") from None
            if e.code == 429:
                raise ForgeError(f"rate limited: {message}", "model_rate_limit") from None
            if e.code == 400:
                raise ForgeError(message, "model_bad_request") from None
            if e.code == 404:
                raise ForgeError(f"the endpoint has no /chat/completions or no such model: {message}",
                                 "model_config") from None
            raise ForgeError(f"the endpoint answered {e.code}: {message}", "model_error") from None
        except (urllib.error.URLError, OSError) as e:
            raise ForgeError(f"cannot reach {self.endpoint}: {getattr(e, 'reason', e)}",
                             "model_unreachable") from None
        except ValueError:
            raise ForgeError("the endpoint did not answer with JSON", "model_error") from None

    def _body(self, system, user, schema, kind):
        body = {"model": self.model, "messages": [{"role": "system", "content": system},
                                                   {"role": "user", "content": user}]}
        if kind == "json_schema":
            body["response_format"] = {"type": "json_schema", "json_schema": {
                "name": "answer", "strict": True, "schema": schema}}
        else:
            body["messages"][1]["content"] += (
                "\n\nAnswer with one JSON object and nothing else, matching this JSON Schema:\n"
                + json.dumps(schema))
            if kind == "json_object":
                body["response_format"] = {"type": "json_object"}
        return body

    def _once(self, system, user, schema):
        while True:
            kind = _FORMATS[self.format]
            try:
                return self._ask(system, user, schema, kind)
            except ForgeError as error:
                if error.category != "model_bad_request":
                    raise
                if kind == "none":
                    raise ForgeError(f"the endpoint refused the request: {error}", "model_error") from None
                # This server does not take that response_format: use the next one from now on.
                with self._lock:
                    self.format = max(self.format, _FORMATS.index(kind) + 1)

    def _ask(self, system, user, schema, kind):
        answer = self._post(self._body(system, user, schema, kind))
        usage = answer.get("usage") or {}
        self._count(usage.get("prompt_tokens"), usage.get("completion_tokens"))
        try:
            choice = answer["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError):
            raise ForgeError("the endpoint's answer has no choices", "model_error") from None
        if message.get("refusal"):
            raise ForgeError(f"the model declined this request: {str(message['refusal'])[:200]}",
                             "model_refusal")
        if choice.get("finish_reason") == "length":
            raise ForgeError("the model's answer was cut off", "model_truncated")
        return parse(message.get("content"), schema)


def parse(content, schema):
    """The JSON object in a model's text, checked for the schema's required keys."""
    if isinstance(content, list):   # some servers answer with content parts
        content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
    text = (content or "").strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    if fenced:
        text = fenced.group(1)
    elif not text.startswith("{"):
        start, end = text.find("{"), text.rfind("}")
        text = text[start:end + 1] if 0 <= start < end else text
    try:
        value = json.loads(text)
    except ValueError:
        raise ForgeError("the model's answer was not the requested JSON", "model_error") from None
    missing = [name for name in schema.get("required", []) if not isinstance(value, dict) or name not in value]
    if missing:
        raise ForgeError(f"the model's answer lacks {', '.join(missing)}", "model_error")
    return value


def ping(endpoint, api_key, model, timeout=30):
    """One tiny request, to tell the operator whether the settings work.
    Returns a short sentence; raises ForgeError with the reason otherwise."""
    probe = OpenAICompatModel(endpoint, api_key, model, timeout=timeout)
    probe.retries = 0
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
              "additionalProperties": False}
    probe._call("You answer in JSON.", 'Answer {"ok": true}.', schema)
    return (f"{model} answered ({_FORMATS[probe.format]} output, "
            f"{probe.usage['input_tokens']} + {probe.usage['output_tokens']} tokens)")
