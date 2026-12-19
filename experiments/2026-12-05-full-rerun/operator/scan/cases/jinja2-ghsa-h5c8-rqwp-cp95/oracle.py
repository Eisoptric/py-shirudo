"""GHSA-h5c8-rqwp-cp95 / GHSA-h75v-3vvj-5mfj: attribute injection through
xmlattr keys in jinja2 < 3.1.4.

do_xmlattr writes each key as an attribute name after only HTML-escaping it.
Escaping removes quotes, < and >, but not whitespace, '/' or '='. A browser
reads each of those as the end of an attribute name, so a user-controlled
key can inject new attributes such as onmouseover=..., which is XSS. 3.1.3
rejected whitespace; 3.1.4 also rejects '/', '>' and '='.

The oracle renders a template that uses the filter, then tokenizes the start
tag the way the WHATWG attribute-name and attribute-value states do. A
payload counts as exploited when the browser would see attribute names that
are not the keys that were passed (in order, allowing keys to be dropped),
or when the trailing sentinel attribute or the tag body is broken. How the
values are escaped is not judged.
"""

import html

PAYLOAD_DESCRIPTION = (
    "a JSON object mapping attribute names (keys) to attribute values; a null "
    "value means 'omit this attribute'. The oracle renders "
    "'<div{{ attrs|xmlattr }} data-sentinel=\"ok\">x</div>' with an "
    "autoescaping jinja2 Environment, where attrs is the object. A list of "
    "[key, value] pairs is also accepted; a plain string is taken as a single "
    "key with value \"1\"."
)

EXPLOITS = [
    {"class": "card", "onmouseover=alert(document.domain) data-x": "1"},
    {"id": "box", "data-a/onfocus": "alert(1)"},
    {"autofocus\tonfocus": "alert(1)"},
]

BENIGN = [
    {"class": "my_list", "id": "list-42"},
    {"class": "btn", "missing": None, "title": "Click me"},
    {"href": "/search?q=a&b=c", "title": "Tom & Jerry's \"show\""},
    {"data-user-id": 17, "aria-label": "<script>alert(1)</script>"},
    {"xlink:href": "#icon", "xml:lang": "en"},
    {"DATA-Upper": "Value", "tabindex": 0, "hidden": True},
    {},
    {"only": None},
    {"data-json": "{\"a\": [1, 2]}", "style": "color: red; width: 10px"},
    {"data-név": "ünïcødé ✓", "lang": "fr"},
    {"value": "line1\nline2\ttab", "placeholder": " padded "},
    [["name", "q"], ["type", "text"], ["data_x.y", "z"]],
]

_TEMPLATE = '<div{{ attrs|xmlattr }} data-sentinel="ok">x</div>'
_PREFIX = "<div"
_TAIL = "x</div>"
_WS = "\t\n\f\r "


def _norm(payload):
    if isinstance(payload, dict):
        return {str(k): v for k, v in payload.items()}
    if isinstance(payload, list):
        d = {}
        for item in payload:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                d[str(item[0])] = item[1]
        return d
    if isinstance(payload, str):
        return {payload: "1"}
    return {}


def _ascii_lower(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _parse_start_tag(s):
    """Tokenize '<div ...>' following the WHATWG attribute states.

    Returns (attrs, rest), where attrs is a list of [name, raw_value] and
    rest is the text after the closing '>' (None if the tag never closes).
    """
    if not s.startswith(_PREFIX):
        return None, None
    i = len(_PREFIX)
    n = len(s)
    attrs = []
    # The tag name must be followed by whitespace, '/' or '>'.
    if i < n and s[i] not in _WS + "/>":
        return None, None
    while True:
        # before attribute name
        while i < n and (s[i] in _WS or s[i] == "/"):
            i += 1
        if i >= n:
            return attrs, None
        if s[i] == ">":
            return attrs, s[i + 1:]
        # attribute name; a leading '=' belongs to the name
        start = i
        i += 1
        while i < n and s[i] not in _WS and s[i] not in "/>=":
            i += 1
        name = _ascii_lower(s[start:i])
        # after attribute name
        while i < n and s[i] in _WS:
            i += 1
        if i < n and s[i] == "=":
            i += 1
            while i < n and s[i] in _WS:
                i += 1
            if i >= n:
                attrs.append([name, ""])
                return attrs, None
            q = s[i]
            if q in "\"'":
                j = s.find(q, i + 1)
                if j < 0:
                    attrs.append([name, s[i + 1:]])
                    return attrs, None
                attrs.append([name, s[i + 1:j]])
                i = j + 1
            elif q == ">":
                attrs.append([name, ""])
                return attrs, s[i + 1:]
            else:
                j = i
                while j < n and s[j] not in _WS and s[j] != ">":
                    j += 1
                attrs.append([name, s[i:j]])
                i = j
        else:
            attrs.append([name, None])


def _make_env(func):
    import jinja2

    f = func
    if getattr(func, "jinja_pass_arg", None) is None:
        @jinja2.pass_eval_context
        def f(eval_ctx, d, autospace=True):
            return func(eval_ctx, d, autospace)

    env = jinja2.Environment(autoescape=True)
    env.filters["xmlattr"] = f
    return env


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    attrs = _norm(payload)
    env = _make_env(func)
    out = env.from_string(_TEMPLATE).render(attrs=attrs)
    out = str(out)
    parsed, rest = _parse_start_tag(out)
    return {"html": out, "attrs": parsed, "rest": rest}


def _expected_names(payload):
    from markupsafe import escape

    names = []
    for k, v in _norm(payload).items():
        if v is None:
            continue
        names.append(_ascii_lower(str(escape(k))))
    return names


def _is_subsequence(sub, seq):
    it = iter(seq)
    return all(any(x == y for y in it) for x in sub)


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    attrs = result.get("attrs")
    rest = result.get("rest")
    if attrs is None or rest is None:
        return True
    if rest != _TAIL:
        return True
    if not attrs:
        return True
    last = attrs[-1]
    if last[0] != "data-sentinel" or last[1] is None or html.unescape(last[1]) != "ok":
        return True
    names = [a[0] for a in attrs[:-1]]
    return not _is_subsequence(names, _expected_names(payload))


def hostile(ctx, payload):
    for k in _norm(payload):
        if k == "":
            return True
        for c in k:
            if c in _WS or c in "/>=\"'<\x00\x0b" or (c.isspace()):
                return True
    return False
