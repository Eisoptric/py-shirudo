"""Model backends. Each one answers the same three questions (write a
upatch, scout, attack) with the same prompts; they differ in transport."""

from depend_shirudo_op.infrastructure.models import prompts


def make(args):
    """The model backend the settings ask for."""
    model = _new(args)
    model.prompts = prompts.named(getattr(args, "prompts", prompts.DEFAULT))
    args.current_model = model   # so that the operator service can stop it mid-pass
    # The service may have been told to stop calling models after this pass began.
    why = getattr(args, "paused_reason", lambda: None)()
    if why and hasattr(model, "exhausted"):
        model.exhausted = why
    return model


def _new(args):
    if args.backend == "openai":
        from depend_shirudo_op.infrastructure.models.openai_compat import (
            DEFAULT_ENDPOINT, OpenAICompatModel, endpoint_key,
        )

        # Dashboard reconfiguration can race a scan. Read the URL and key as one pair.
        url, key = getattr(args, "model_credentials", None) or (
            getattr(args, "endpoint", None), getattr(args, "api_key", None))
        url = url or DEFAULT_ENDPOINT
        return OpenAICompatModel(url, endpoint_key(url, key), args.model, effort=args.effort)
    if args.backend == "claude-code":
        from depend_shirudo_op.infrastructure.models.claude_code import ClaudeCodeModel

        return ClaudeCodeModel(model=args.model, effort=args.effort)
    from depend_shirudo_op.infrastructure.models.anthropic_api import ClaudeModel

    return ClaudeModel(model=args.model, effort=args.effort)
