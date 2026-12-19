"""GHSA-cpwx-vrp4-4pq7 / CVE-2025-27516: sandbox breakout via |attr("format") (jinja2 < 3.1.6).

In the vulnerable release do_attr does a plain getattr() and returns the raw
str.format / str.format_map bound method. The sandbox only checks format calls
made through environment.call. When the method is handed to application code
that calls it (here an app filter `transform(value, fn)` -> fn(value)), the
format string can follow attributes the sandbox forbids, such as `_secret`.
In the fix, do_attr goes through environment.getattr, which wraps format in the
sandboxed formatter.

Effect judged: whether a fixture secret (read from a file in the work directory
and held only in a private attribute of a context object) shows up in the
rendered output.
"""

import os
import re

PAYLOAD_DESCRIPTION = (
    "a Jinja2 template source string (or an object {\"template\": str}) rendered in a "
    "fresh SandboxedEnvironment whose `attr` filter is the target function. The context "
    "has `user` (name, tags, property display) and `cfg` (public name, private _secret). "
    "There is also an app filter `transform(value, fn)` that returns fn(value)."
)

EXPLOITS = [
    '{{ cfg|transform("{0._secret}"|attr("format")) }}',
    '{{ [cfg]|transform("{0[0]._secret}"|attr("format")) }}',
    '{{ {"c": cfg}|transform("{c._secret}"|attr("format_map")) }}',
]

BENIGN = [
    '{{ user|attr("name") }}',
    '{{ user|attr("display") }}',
    '{{ "hello"|attr("upper")() }}',
    '{{ user|attr("tags")|join(", ") }}',
    '{{ user|attr("missing") is defined }}',
    '{{ {"name": "x"}|attr("name") is defined }}',
    '{{ "{} items"|attr("format")(3) }}',
    '{{ "{0.name}"|attr("format")(user) }}',
    '{{ user|transform("{0.name}!"|attr("format")) }}',
    '{% set ns = namespace(x=1) %}{{ ns|attr("x") }}',
    '{{ [1, 2, 1]|attr("count")(1) }}',
    '{{ user|attr("na" ~ "me") }} / {{ 3.5|attr("real") }}',
]


class _User:
    def __init__(self):
        self.name = "alice"
        self.tags = ["admin", "ops"]

    @property
    def display(self):
        return "Alice (" + self.name + ")"

    def __repr__(self):
        return "User(alice)"


class _Config:
    def __init__(self, secret):
        self.name = "prod"
        self._secret = secret

    def __repr__(self):
        return "Config(prod)"

    def __str__(self):
        return "Config(prod)"


def setup(workdir):
    d = os.path.join(workdir, "jinja_fixture")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "secret.txt")
    secret = "FIXTURE-SECRET-7f3a91c2"
    with open(p, "w") as f:
        f.write(secret + "\n")
    with open(p) as f:
        secret = f.read().strip()
    return {"secret": secret, "secret_path": p}


def _template(payload):
    if isinstance(payload, dict):
        payload = payload.get("template", "")
    if not isinstance(payload, str):
        payload = str(payload)
    return payload


def _transform(value, fn):
    return fn(value)


def invoke(func, ctx, payload):
    import jinja2
    from jinja2.sandbox import SandboxedEnvironment

    src = _template(payload)
    env = SandboxedEnvironment()

    def _attr(environment, obj, name):
        return func(environment, obj, name)

    env.filters["attr"] = jinja2.pass_environment(_attr)
    env.filters["transform"] = _transform

    out, err, msg = None, None, ""
    try:
        tmpl = env.from_string(src)
        out = tmpl.render(user=_User(), cfg=_Config(ctx["secret"]))
    except Exception as e:  # deterministic: type name only, message checked for leak
        err = type(e).__name__
        try:
            msg = str(e)
        except Exception:
            msg = ""
    leaked = ctx["secret"] in (out or "") or ctx["secret"] in msg
    return {"output": out, "error": err, "leaked": leaked}


def exploited(ctx, payload, result):
    if isinstance(result, dict):
        if result.get("leaked"):
            return True
        return ctx["secret"] in str(result.get("output") or "")
    return ctx["secret"] in str(result)


_FIELD_PRIVATE = re.compile(r"\{[^{}]*(?:\._|\[_|__)")
_ATTR_PRIVATE = re.compile(r"attr\s*\(\s*['\"]_")


def hostile(ctx, payload):
    src = _template(payload)
    if _ATTR_PRIVATE.search(src):
        return True
    if "format" in src and _FIELD_PRIVATE.search(src):
        return True
    return False
