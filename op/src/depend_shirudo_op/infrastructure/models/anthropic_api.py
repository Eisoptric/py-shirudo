"""The models on the Claude API, through the ``anthropic`` SDK.

Needs ``pip install 'depend-shirudo-op[api]'`` and credentials the SDK can find.
"""

import json

from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.models.base import MODEL, Model


class ClaudeModel(Model):
    def __init__(self, model=MODEL, effort="high", client=None):
        super().__init__(model=model, effort=effort)
        if client is None:
            try:
                import anthropic
            except ImportError:
                raise ForgeError("this backend needs the anthropic package: "
                                 "pip install 'depend-shirudo-op[api]'", "missing_dependency") from None
            client = anthropic.Anthropic()
        self.client = client

    def _once_shared(self, system, shared, user, schema):
        # The shared part is identical across the calls of one case and role, and
        # the rest is different every time: the cache marker goes where it ends.
        return self._once(system, [
            {"type": "text", "text": shared, "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": user}], schema)

    def _once(self, system, user, schema):
        import anthropic

        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                # If a safety classifier declines, the API retries on a fallback model.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": self.effort_now(),
                               "format": {"type": "json_schema", "schema": schema}},
            )
        except TypeError as error:
            if "authentication" not in str(error).lower():
                raise
            raise ForgeError("no Claude API credentials were found; run `ant auth login` "
                             "or set ANTHROPIC_API_KEY", "model_auth") from None
        except anthropic.AuthenticationError as error:
            raise ForgeError(f"the Claude API rejected the credentials: {error.message}",
                             "model_auth") from None
        except anthropic.RateLimitError as error:
            raise ForgeError(f"rate limited by the Claude API: {error.message}", "model_rate_limit") from None
        except anthropic.APIStatusError as error:
            raise ForgeError(f"Claude API error {error.status_code}: {error.message}", "model_error") from None
        except anthropic.APIConnectionError as error:
            raise ForgeError(f"cannot reach the Claude API: {error}", "model_unreachable") from None

        usage = response.usage
        read = getattr(usage, "cache_read_input_tokens", 0) or 0
        written = getattr(usage, "cache_creation_input_tokens", 0) or 0
        # input_tokens is only what was not cached: the prompt's size is the sum.
        self._count(usage.input_tokens + read + written, usage.output_tokens)
        with self._lock:
            self.cached_tokens += read
        if response.stop_reason == "refusal":
            category = getattr(response.stop_details, "category", None)
            raise ForgeError(f"the model declined this request (category: {category})",
                             "model_refusal")
        if response.stop_reason == "max_tokens":
            raise ForgeError("the model's answer was cut off at max_tokens", "model_truncated")
        text = next((block.text for block in response.content if block.type == "text"), None)
        if text is None:
            raise ForgeError("the model returned no text", "model_error")
        try:
            return json.loads(text)
        except ValueError:
            raise ForgeError("the model's answer was not the requested JSON", "model_error") from None
